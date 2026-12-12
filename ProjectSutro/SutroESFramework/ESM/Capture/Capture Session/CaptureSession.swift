//
//  CaptureSession.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 10/4/26.
//

import Foundation
import EndpointSecurity
import OSLog


// MARK: - Capture session
/// Endpoint Security capture split across one client per ``EventClass``: what the Security Extension runs for Mac
/// Monitor, and what it can run for each `macmonitor` stream.
///
/// **Clients:** each client subscribes only to its class's share of the events (``EventClassTable``). Endpoint
/// Security hands each client its messages serially on the client's own queue, so the classes are handled in parallel
/// and a flood of file events no longer holds up process events. There's no worker pool: each event is built and
/// encoded in its client's handler.
///
/// **Mutes:** every client mutes this process and has the same path mutes: the configuration's (the saved mute set,
/// or none), then each list ``applyMutes(_:)`` is given. They're in place before the first subscription, so no message
/// arrives unmuted.
///
/// **Field filters:** every lane checks the configuration's ``FieldFilter``s, then those ``setFieldFilter(_:enabled:)``
/// turns on, before it builds an event. They're in place before any client is created, so no message arrives
/// unfiltered.
///
/// **Indicators:** every lane stamps each event it builds with the indicators it matches: the configuration's set,
/// then each set ``applyIndicators(_:)`` is given. The first is in place before any client is created, so no event
/// goes out unevaluated.
///
/// **Network flows:** a session given a network statistics client records flows on a lane of its own while it
/// subscribes to a flow event (``FlowLane``). That lane follows the session's recording, Sensor ID, mutes and
/// indicators, and its counters are never the Endpoint Security clients'.
///
/// **Order:** each class's events are emitted in the order its client delivers them, so `fork`, `exec`, and `exit`
/// keep Endpoint Security's order, including while an app's exec is held (``EventHold``). Classes interleave
/// in the order their events are handled. Nothing re-sorts them by `mach_time`.
///
/// **Threading:** not thread-safe. Create the session and call it on one serial queue. Only the clients' handlers,
/// the exec lane's ``EventHold`` and the network lane run elsewhere, and they call `emit`, which must not block or call
/// back into the session. The hold calls it from the upgrader's queue or a utility queue, when it releases a held exec
/// and the events behind it, and the network lane from the network client's delivery queue. Either way a class's
/// events are emitted one at a time.
public final class CaptureSession {
    /// The Endpoint Security clients each session holds, which count against the system's limit.
    public static let clientsPerSession: Int = EventClass.endpointSecurity.count
    /// Names the session in the log.
    public let label: String
    /// The subscribed events, in the order they were subscribed.
    public internal(set) var subscribedEvents: [es_event_type_t]
    /// The field filters every lane checks, at most one per event (``setFieldFilter(_:enabled:)``).
    public private(set) var fieldFilters: Set<FieldFilter>
    /// Endpoint Security's own default mutes (``ESMutedPath`` JSON), read before any of Mac Monitor's were applied.
    public let appleMuteSet: Set<String>
    /// The path mutes every client was last given (``applyMutes(_:)``), on top of Endpoint Security's own.
    public internal(set) var appliedMutes: MuteList
    /// The indicators every lane was last given (``applyIndicators(_:)``), or `nil` for none.
    public internal(set) var indicators: CompiledIndicators?
    /// The session's own chains for their sequences (``SessionChains``), or `nil` without indicators.
    var chains: SessionChains?
    /// The most open chains its sequences hold together (``CaptureConfiguration/chainBudget``).
    let chainBudget: Int
    /// Serialize and emit events? A new session isn't recording. Setting it never waits for an event being built.
    public var isRecording: Bool = false {
        didSet {
            lanes.forEach { $0.setRecording(isRecording) }
            flowLane?.setRecording(isRecording)
        }
    }
    /// One lane per Endpoint Security class, in ``EventClass/endpointSecurity`` order.
    let lanes: [CaptureLane]
    /// The network lane, which reads flows while the session subscribes to them, or `nil` for a session that can't.
    let flowLane: FlowLane?
    /// Kept running until the session stops (``LineageMonitor/acquire(seeded:)``), or `nil` when it tracks none.
    private let lineage: LineageMonitor?
    /// The process tree the session follows, which ``lineage`` tells while it runs, or `nil` for none.
    let tree: ProcessTree?
    /// Scans the file lane's written files and the scripts the process lane's execs run, or `nil` when the session
    /// doesn't scan.
    let scanner: FileScanner?
    /// Has the session acquired the scanner? Only while it scans and subscribes to closes or execs.
    var isScanning = false
    /// Does the session scan written files and the scripts execs run, while it subscribes to closes or execs? Only
    /// one with a scanner can.
    public internal(set) var scansWrittenFiles: Bool
    /// Computes the Sensor ID stamped on events.
    private let makeSensorID: () -> String
    private(set) var isStopped: Bool = false
    /// How long starting waits for the lineage table to hold the processes that were already running
    /// (``LineageMonitor/waitUntilSeeded(timeout:)``).
    static let seedTimeout: DispatchTimeInterval = .seconds(2)
    /// How long stopping waits for the events being built, unless a test sets ``closeTimeout``.
    static let defaultCloseTimeout: DispatchTimeInterval = .seconds(1)
    /// How long ``stop()`` waits for an event being built before it leaves that client to be deleted once it's done.
    var closeTimeout = CaptureSession.defaultCloseTimeout
    /// When drops were last reported (uptime nanoseconds), for ``reportDrops(now:)``.
    var lastDropReport: UInt64?
    static let logger = Logger(subsystem: "com.swiftlydetecting.agent.securityextension", category: "CaptureSession")
    
    /// Create, mute, and subscribe one live Endpoint Security client per class, with network flows read from the
    /// shared client (``NetworkStatisticsClient/shared``). Not recording until ``isRecording`` is set.
    ///
    /// - Parameters:
    ///   - configuration: The events to subscribe to, and the mutes.
    ///   - emit: Receives each event, on its client's handler queue. It must not block or call back into the session.
    /// - Throws: ``CaptureStartError``, once every client already created is deleted.
    public convenience init(_ configuration: CaptureConfiguration,
                            emit: @escaping (CapturedEvent) -> Void) throws {
        try self.init(configuration, clients: LiveEndpointSecurityClientFactory(), serializer: MessageSerializer(),
                      sensorID: EndpointSecurityManager.makeSensorID, launchServices: LaunchServicesReader.shared,
                      scanner: configuration.scansWrittenFiles || configuration.scanningCanChange ? .shared : nil,
                      lineage: .shared, flows: .shared, emit: emit)
    }
    
    /// Create, mute, and subscribe one client per class. Not recording until ``isRecording`` is set.
    ///
    /// 1. Create every client before configuring any. A client gets no messages until it subscribes, so if one is
    ///    refused (usually because the system has too many clients) the others are simply deleted.
    /// 2. Read Endpoint Security's default mutes from the first client.
    /// 3. Mute this process and the configuration's paths on each client, then subscribe each to its class's events.
    ///
    /// - Parameters:
    ///   - configuration: The events to subscribe to, the mutes, the field filters, and the indicators.
    ///   - factory: Makes the clients.
    ///   - serializer: Builds each event's JSON.
    ///   - makeSensorID: Computes the Sensor ID stamped on events, now and on ``refreshSensorID()``.
    ///   - launchServices: Lets the exec lane hold app execs (``EventHold``). `nil` holds nothing.
    ///   - scanner: Scans the written files the file lane's closes name, and the scripts the process lane's execs
    ///     run, while the session subscribes to closes or execs. `nil` scans nothing.
    ///   - lineage: Kept running while the session captures, so its execs and forks are stamped with their
    ///     ancestors' keys and its indicators can read an event's ancestors (``LineageMonitor``). `nil` tracks
    ///     none, as does a monitor Endpoint Security refuses a client. A session with a tree needs one.
    ///   - flows: Reads network flows while the session subscribes to them (``FlowLane``). `nil` records none.
    ///   - emit: Receives each event in its class's order. It must not block or call back into the session.
    /// - Throws: ``CaptureStartError``, once every client already created is deleted.
    init(_ configuration: CaptureConfiguration, clients factory: any EndpointSecurityClientFactory,
         serializer: any EventSerializing, sensorID makeSensorID: @escaping () -> String,
         launchServices: LaunchServicesReading? = nil, scanner: FileScanner? = nil, lineage: LineageMonitor? = nil,
         flows: NetworkStatisticsClient? = nil, emit: @escaping (CapturedEvent) -> Void) throws {
        let label = configuration.label
        let events = Self.capturable(configuration.events, label: label, recordsFlows: flows != nil)
        let sensorID = makeSensorID()
        let table = FieldFilter.table(configuration.fieldFilters)
        let chains = configuration.indicators.map { SessionChains(for: $0, budget: configuration.chainBudget) }
        /// Before any client of the session's, so the table and the tree are told of forks before a lane hands
        /// over an event.
        let tree = configuration.tree
        let ancestry = try Self.holdLineage(lineage, for: tree, label: label)
        /// Until the processes that were already running are in the table, an event of one of them finds its
        /// ancestors by their keys alone, and a rule on them misses.
        if ancestry != nil, lineage?.waitUntilSeeded(timeout: Self.seedTimeout) == false {
            Self.logger.error("\(label, privacy: .public) started before lineage knew the running processes.")
        }
        /// One for the session: whichever lane first names an ancestor describes it.
        let snapshots = SnapshotLedger()
        let lanes = EventClass.endpointSecurity.map {
            CaptureLane($0, label: label, sensorID: sensorID, serializer: serializer, fieldFilters: table,
                        indicators: configuration.indicators, chains: chains, launchServices: launchServices,
                        scanner: scanner, scansWrittenFiles: configuration.scansWrittenFiles,
                        holdLine: configuration.holdLine, lineage: ancestry, snapshots: snapshots, tree: tree,
                        emit: emit)
        }
        flowLane = flows.map {
            FlowLane(client: $0, sensorID: sensorID, indicators: configuration.indicators, chains: chains,
                     mutes: FlowMutes(configuration.mutes), mutesSelf: configuration.mutesSelf,
                     recordsURLPaths: configuration.recordsURLPaths, lineage: ancestry, snapshots: snapshots,
                     tree: tree, emit: emit)
        }
        do {
            try Self.createClients(for: lanes, with: factory, label: label)
        } catch {
            Self.releaseLineage(lineage, for: tree)
            throw error
        }
        appleMuteSet = Set((lanes.first?.client?.mutedPaths() ?? []).map { ProcessHelpers.eventToJSON(value: $0) })
        if configuration.mutesSelf { lanes.forEach { $0.muteSelf() } }
        let mutes = Self.endpointSecurityChanges(from: MuteList(), to: configuration.mutes)
        lanes.forEach { $0.apply(mutes) }
        do {
            try Self.subscribe(lanes, to: events, label: label)
        } catch {
            Self.releaseLineage(lineage, for: tree)
            throw error
        }
        self.lineage = lineage
        self.tree = tree
        self.scanner = scanner
        scansWrittenFiles = scanner != nil && configuration.scansWrittenFiles

        self.label = label
        self.lanes = lanes
        self.makeSensorID = makeSensorID
        appliedMutes = configuration.mutes
        subscribedEvents = events
        fieldFilters = configuration.fieldFilters
        indicators = configuration.indicators
        self.chains = chains
        chainBudget = configuration.chainBudget
        updateScanning()
        updateFlows()
        let shares = lanes.map { lane in "\(lane.eventClass.rawValue) \(events.filter(lane.serves).count)" }
        let filters = configuration.fieldFilters.map(\.rawValue).sorted().joined(separator: ", ")
        Self.logger.log("""
            \(label, privacy: .public): capturing with \(lanes.count) Endpoint Security clients \
            (events: \(shares.joined(separator: ", "), privacy: .public); \
            field filters: \(filters.isEmpty ? "none" : filters, privacy: .public); \
            \(Self.describe(configuration.indicators), privacy: .public)).
            """)
    }
    
    deinit {
        stop()
    }
    
    /// Recompute the Sensor ID, which follows the console user, and stamp it on events from now on. Never waits for an
    /// event being built.
    public func refreshSensorID() {
        let sensorID = makeSensorID()
        lanes.forEach { $0.setSensorID(sensorID) }
        flowLane?.setSensorID(sensorID)
    }
    
    /// Subscribe to, or unsubscribe from, one event on the client of its class, or a network flow event on the
    /// network lane.
    ///
    /// - Parameters:
    ///   - event: A NOTIFY event Mac Monitor models, or a network flow event.
    ///   - enabled: `true` to subscribe, `false` to unsubscribe.
    /// - Returns: `true` if Endpoint Security, or the network lane, accepted the request. `false` after ``stop()``,
    ///   or for an event Mac Monitor doesn't model (an AUTH event, or an unknown name read as `ES_EVENT_TYPE_LAST`).
    @discardableResult
    public func setSubscription(_ event: es_event_type_t, enabled: Bool) -> Bool {
        if let flow = MacMonitorEvent(event) { return setSubscription(flow, enabled: enabled) }
        guard !isStopped, Self.isCapturable(event),
              let client = lanes.first(where: { $0.serves(event) })?.client else { return false }
        /// The scanner is held before the client can hand over the first close or exec.
        if enabled { updateScanning(subscribingTo: event) }
        guard enabled ? client.subscribe([event]) : client.unsubscribe([event]) else {
            Self.logger.error("""
                \(self.label, privacy: .public): Endpoint Security refused to \
                \(enabled ? "subscribe to" : "unsubscribe from", privacy: .public) \
                \(eventTypeToString(from: event), privacy: .public).
                """)
            updateScanning()
            return false
        }
        if !enabled {
            subscribedEvents.removeAll { $0 == event }
        } else if !subscribedEvents.contains(event) {
            subscribedEvents.append(event)
        }
        updateScanning()
        return true
    }
    
    /// Turn a field filter on, replacing any other on its event, or off, on every lane from the next message. An
    /// event already being built still goes out.
    ///
    /// - Parameters:
    ///   - filter: The filter.
    ///   - enabled: `true` to turn it on, `false` to turn it off.
    /// - Returns: `false` after ``stop()``.
    @discardableResult
    public func setFieldFilter(_ filter: FieldFilter, enabled: Bool) -> Bool {
        guard !isStopped else { return false }
        fieldFilters = fieldFilters.filter { $0.event != filter.event }
        if enabled { fieldFilters.insert(filter) }
        let table = FieldFilter.table(fieldFilters)
        lanes.forEach { $0.setFieldFilters(table) }
        Self.logger.log("""
            \(self.label, privacy: .public): field filter \(filter.rawValue, privacy: .public) \
            \(enabled ? "on" : "off", privacy: .public).
            """)
        return true
    }
    
    /// Stop capturing and delete every client. Calling it again does nothing.
    ///
    /// 1. `es_unsubscribe_all` on each client: Endpoint Security stops generating messages for it.
    /// 2. Close every lane: messages still on their way are counted and ignored, as they are when recording stops.
    /// 3. Wait up to ``closeTimeout`` for the events being built. A lane that's done calls Endpoint Security and emits
    ///    no more, and `es_delete_client` deletes its client. `ESClient.h` forbids overlapping that with any other call
    ///    on the client, and nothing can make one: this queue makes every other call.
    /// 4. A lane still building an event at the deadline (a script read from a slow disk, a signature `trustd` is slow
    ///    to check) drops it, and its client is deleted on a background queue once the event is done. So a slow event
    ///    never holds up this queue, and nothing is emitted once this returns.
    /// 5. The network lane closes with the others and is waited for by the same deadline. It's unregistered from
    ///    the network statistics client, which closes its socket once no session records flows.
    public func stop() {
        guard !isStopped else { return }
        isStopped = true
        let deadline = DispatchTime.now() + closeTimeout
        flowLane?.close()
        Self.tearDown(lanes, by: deadline)
        stopFlows(by: deadline)
        Self.releaseLineage(lineage, for: tree)
        updateScanning()
        Self.logger.log("\(self.label, privacy: .public): stopped capturing and deleted its Endpoint Security clients.")
        logStatistics()
    }
}


// MARK: - Starting and stopping
extension CaptureSession {
    /// The events a session can subscribe to, each once, in their order: the NOTIFY events Mac Monitor models, and
    /// the network flow events for a session that can record them.
    ///
    /// - Parameters:
    ///   - events: The requested events.
    ///   - label: Names the session in the log, which lists the events left out.
    ///   - recordsFlows: Can the session record network flows?
    /// - Returns: The events that are kept.
    static func capturable(_ events: [es_event_type_t], label: String,
                           recordsFlows: Bool = false) -> [es_event_type_t] {
        var seen = Set<UInt32>()
        let isKept = { (event: es_event_type_t) in
            isCapturable(event) || recordsFlows && MacMonitorEvent(event) != nil
        }
        let kept = events.filter { isKept($0) && seen.insert($0.rawValue).inserted }
        let leftOut = events.filter { !isKept($0) }.map { eventTypeToString(from: $0) }
        if !leftOut.isEmpty {
            logger.error("""
                \(label, privacy: .public): not subscribing to events Mac Monitor doesn't model: \
                \(leftOut.joined(separator: ", "), privacy: .public).
                """)
        }
        return kept
    }
    
    /// Can a session subscribe to an event?
    ///
    /// - Parameter event: An event type.
    /// - Returns: `true` for a NOTIFY event Mac Monitor models (`supportedEvents`).
    static func isCapturable(_ event: es_event_type_t) -> Bool {
        supportedEvents.contains(event)
    }
    
    /// Create a client for each lane, all or nothing.
    ///
    /// - Parameters:
    ///   - lanes: The lanes, each given its client.
    ///   - factory: Makes the clients.
    ///   - label: Names the session in the log.
    /// - Throws: ``CaptureStartError/clientRefused(_:_:)``, once every client already created is deleted. None has
    ///   subscribed yet, so none has had a message.
    private static func createClients(for lanes: [CaptureLane], with factory: any EndpointSecurityClientFactory,
                                      label: String) throws {
        for lane in lanes {
            do {
                lane.attach(try factory.makeClient(handler: lane.handle))
            } catch {
                let result = (error as? ClientRefusal)?.result ?? .internalSubsystem
                lanes.forEach { $0.deleteClient() }
                logger.error("""
                    \(label, privacy: .public): Endpoint Security refused the \
                    \(lane.eventClass.rawValue, privacy: .public) client (result \(result.rawValue)). \
                    Deleted the clients already created.
                    """)
                throw CaptureStartError.clientRefused(lane.eventClass, result)
            }
        }
    }
    
    /// Subscribe each lane's client to its class's share of the events, all or nothing.
    ///
    /// - Parameters:
    ///   - lanes: The lanes, each with its client.
    ///   - events: Every event to subscribe to.
    ///   - label: Names the session in the log.
    /// - Throws: ``CaptureStartError/subscriptionFailed(_:)``, once every client is torn down.
    private static func subscribe(_ lanes: [CaptureLane], to events: [es_event_type_t], label: String) throws {
        let split = EventClassTable.split(events)
        for lane in lanes where lane.client?.subscribe(split[lane.eventClass] ?? []) != true {
            tearDown(lanes, by: .now() + defaultCloseTimeout)
            logger.error("""
                \(label, privacy: .public): the \(lane.eventClass.rawValue, privacy: .public) client couldn't \
                subscribe to its events. Deleted every client.
                """)
            throw CaptureStartError.subscriptionFailed(lane.eventClass)
        }
    }
    
    /// Unsubscribe every client, close every lane, then delete every client (see ``stop()``).
    ///
    /// - Parameters:
    ///   - lanes: The lanes.
    ///   - deadline: When to stop waiting for the events being built.
    private static func tearDown(_ lanes: [CaptureLane], by deadline: DispatchTime) {
        lanes.forEach { _ = $0.client?.unsubscribeAll() }
        lanes.forEach { $0.close() }
        lanes.forEach { $0.deleteClient(by: deadline) }
    }
}
