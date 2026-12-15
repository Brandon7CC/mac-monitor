//
//  IndicatorEngine.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 11/8/26.
//

import Foundation
import Combine
import OSLog


// MARK: - Indicator engine
/// Mac Monitor's side of the Mac's indicator set (agent context): the one set the Security Extension keeps and stamps
/// every captured event with (``SavedIndicatorSet``), asked for and changed over XPC (``IndicatorRequest``).
///
/// It publishes the set as the Security Extension last sent it, why it can't run some of them (``problems``), and
/// whether this Mac Monitor may change it (``canChangeIndicators``). Every change is a request. Its reply is the set
/// after it. A change anyone makes is posted, and the set is asked for again (``connect(_:changes:)``), so one
/// `macmonitor` made shows at once. A request with no reply, from a Security Extension older than 3.1 or
/// none at all, leaves the set as it was and read-only (``Connection/unavailable``), with ``updateNotice``. There's no
/// timeout of its own: XPC's reply or error decides. Mac Monitor's transport sends nothing to a Security Extension
/// that hasn't said it answers (``SensorSupport``), since a request it doesn't know would close the connection.
///
/// The last set is kept in user defaults with its collections (``cacheKey``, ``collectionsCacheKey``), for Open
/// Trace, a missing Security Extension and an export's fallback, read on any thread with ``cachedSet(in:)``. Without
/// one, it's ``Indicator/defaults``, with no collections.
///
/// **Threading:** use it on the main queue. The transport replies there.
public final class IndicatorEngine: ObservableObject {
    /// Sends an encoded ``IndicatorRequest`` and calls back on the main queue with the encoded ``IndicatorReply``, or
    /// `nil` when the request failed.
    public typealias Transport = (_ request: Data, _ reply: @escaping (Data?) -> Void) -> Void

    /// How the engine last heard from the Security Extension.
    public enum Connection: Equatable, Sendable {
        /// Nothing asked yet: the cached set shows.
        case waiting
        /// The Security Extension answered.
        case connected
        /// A request got no reply: the Security Extension is missing or older than 3.1.
        case unavailable
    }

    /// The user default that keeps the last set the Security Extension sent, as a JSON array of indicators: the shape
    /// Mac Monitor 3.3 and earlier read and write there, so one opened after this one keeps reading it.
    public static let cacheKey = "indicators.cache"
    /// The user default that keeps the collections that set's predicates name, as a JSON array of collections,
    /// written with it.
    public static let collectionsCacheKey = "indicators.collections.cache"
    /// The user default that keeps Mac Monitor's own indicators as the Security Extension last sent them, as a JSON
    /// array of indicators.
    public static let baselineCacheKey = "indicators.baseline.cache"
    /// The user default that keeps which indicator pack those are, by its sequence: 0 for a build's own.
    public static let packCacheKey = "indicators.pack.cache"
    /// Posted on the main queue by ``EndpointSecurityManager`` once the Security Extension answers a handshake: its
    /// indicators may have changed while it was away, so they're asked for again.
    public static let sensorReady = Notification.Name("IndicatorEngine.sensorReady")
    /// Shown while the Security Extension doesn't answer indicator requests.
    public static let updateNotice = """
        The Security Extension doesn't answer for this Mac's indicators. Update the Security Extension to see and \
        change them; until then, the indicators shown are the last it sent.
        """

    /// The set, in order, as the Security Extension last sent it, or the cache until it does.
    @Published public private(set) var indicators: [Indicator]
    /// The collections the set's predicates name, as the Security Extension last sent them, or the cache's until it
    /// does. None from one older than 3.4, which has none.
    @Published public private(set) var collections: IndicatorCollections
    /// The names of the saved collections the Security Extension can't read, kept as they were saved, in name order
    /// (``IndicatorReply/unreadableCollections``): a collection with one of these names replaces it, and removing
    /// one by name takes it out. None until it answers.
    @Published public private(set) var unreadableCollections: [String] = []
    /// Mac Monitor's own indicators as the Security Extension has them, which Restore Defaults brings back: this
    /// build's, until it says, and from one older than 3.2, which doesn't.
    @Published public private(set) var baseline: [Indicator] = Indicator.defaults
    /// Which release Mac Monitor's own indicators are, and whether a pack was installed since this build. `nil` until
    /// the Security Extension says, and from one older than 3.2.
    @Published public private(set) var pack: IndicatorPackStatus?
    /// A newer indicator pack the last look found, and what installing it would do. `nil` once it's installed, or
    /// when a later look finds none.
    @Published public private(set) var packOffer: IndicatorPackOffer?
    /// Is a look for a newer pack under way?
    @Published public private(set) var isLookingForPack = false
    /// Why the Security Extension can't run an indicator, by its identity.
    @Published public private(set) var problems: [UUID: String] = [:]
    /// How the engine last heard from the Security Extension.
    @Published public private(set) var connection: Connection = .waiting
    /// What this Mac Monitor may do with the set, as the Security Extension last said.
    @Published public private(set) var access: MuteAccess?
    /// Can nobody change the set? A newer Mac Monitor saved it.
    @Published public private(set) var isReadOnly = false
    /// The release whose rules the Security Extension runs, as its last reply said (``IndicatorReply/engineRelease``),
    /// which decides the kinds of rule and the collections it takes (``runs(_:)``, ``runsCollections``). `nil` until
    /// it answers.
    @Published public private(set) var sensorRelease: ReleaseVersion?
    /// Something to tell the user about the set: recovered, read-only, or ``updateNotice``.
    @Published public private(set) var notice: String?
    /// Why the last change was refused, or `nil` when it wasn't. Settings shows it and clears it.
    @Published public var failure: String?

    /// May this Mac Monitor change the set now? Only once the Security Extension answered, while it may write, and
    /// while the set isn't read-only.
    public var canChangeIndicators: Bool { connection == .connected && access == .write && !isReadOnly }

    /// The set and the collections its predicates name, as the readers that match them take them.
    public var indicatorSet: IndicatorSet { IndicatorSet(indicators, collections: collections) }

    private let defaults: UserDefaults
    private var transport: Transport?
    /// Has a request been sent? A change the Security Extension posts asks for nothing until one has.
    private var hasAsked = false
    /// Asks for the set again after each change the Security Extension posts, once a request has been sent.
    private var changeNotice: IndicatorChangeNotice?
    private let logger = Logger(subsystem: "com.swiftlydetecting.agent", category: "IndicatorEngine")

    /// - Parameters:
    ///   - defaults: Where the last set is kept.
    ///   - transport: Sends requests to the Security Extension, or `nil` until ``connect(_:changes:)``: until then,
    ///     nothing can change. One given here doesn't follow the Security Extension's change notification.
    public init(defaults: UserDefaults = .standard, transport: Transport? = nil) {
        self.defaults = defaults
        self.transport = transport
        let cached = Self.cachedSet(in: defaults)
        (indicators, collections) = (cached.indicators, cached.collections)
    }

    /// Send requests over a transport from now on, and ask for the set again after each change the Security
    /// Extension posts, whoever made it. A post asks nothing until a first request was sent, so nothing goes to the
    /// Security Extension before the handshake. One that comes while the first is on its way asks again.
    ///
    /// - Parameters:
    ///   - transport: Sends requests to the Security Extension.
    ///   - changes: The notification the Security Extension posts: ``SensorXPC/indicatorsChangedNotification``,
    ///     unless a test passes its own.
    public func connect(_ transport: @escaping Transport,
                        changes: String = SensorXPC.indicatorsChangedNotification) {
        self.transport = transport
        changeNotice = IndicatorChangeNotice(name: changes) { [weak self] in
            if let self, hasAsked { refresh() }
        }
    }

    /// The last set the Security Extension sent and its collections, read on any thread, such as a search's worker.
    /// Both are written together. An indicator or a collection that doesn't read is left out, and so is a
    /// collection past the Mac's limits. A set Mac Monitor 3.3 and earlier kept reads with no collections.
    ///
    /// - Parameter defaults: Where it's kept.
    /// - Returns: It, or ``Indicator/defaults`` with no collections when none was kept or it can't be read.
    public static func cachedSet(in defaults: UserDefaults = .standard) -> IndicatorSet {
        let indicators = defaults.data(forKey: cacheKey).flatMap(lossyIndicators) ?? Indicator.defaults
        let collections = defaults.data(forKey: collectionsCacheKey)
            .flatMap { try? JSONDecoder().decode([Lossy<IndicatorCollection>].self, from: $0) }?
            .compactMap(\.value) ?? []
        return IndicatorSet(indicators, collections: IndicatorCollections(keeping: collections))
    }

    /// Mac Monitor's own indicators as the Security Extension last sent them, read on any thread, such as an
    /// export's worker: what each hit Mac Monitor matches itself says it's a default of, or edited from. One that
    /// doesn't read is left out.
    ///
    /// - Parameter defaults: Where they're kept.
    /// - Returns: Them, or ``Indicator/defaults`` when none were kept or they can't be read.
    public static func cachedBaseline(in defaults: UserDefaults = .standard) -> [Indicator] {
        defaults.data(forKey: baselineCacheKey).flatMap(lossyIndicators) ?? Indicator.defaults
    }

    /// - Parameter data: A JSON array of indicators.
    /// - Returns: Each indicator that reads, or `nil` when it isn't an array.
    private static func lossyIndicators(_ data: Data) -> [Indicator]? {
        (try? JSONDecoder().decode([Lossy<Indicator>].self, from: data))?.compactMap(\.value)
    }

    /// Which indicator pack Mac Monitor's own indicators are, as the Security Extension last said, for the hits Mac
    /// Monitor matches itself (``RecordIndicators``).
    ///
    /// - Parameter defaults: Where it's kept.
    /// - Returns: The pack's sequence, or 0 when none was kept or they're a build's own.
    public static func cachedPack(in defaults: UserDefaults = .standard) -> Int {
        defaults.integer(forKey: packCacheKey)
    }

    // MARK: Requests

    /// Ask for the set again: when the Security Extension is ready or posts a change, Settings > Indicators appears,
    /// or Mac Monitor becomes active, so changes `macmonitor` or another user made show.
    public func refresh() {
        send(IndicatorRequest(.list))
    }

    /// Send a request and publish the set it replies with.
    ///
    /// - Parameters:
    ///   - request: The request.
    ///   - completion: Called on the main queue with the reply, or `nil` when there was none.
    public func send(_ request: IndicatorRequest, completion: ((IndicatorReply?) -> Void)? = nil) {
        guard let transport else {
            completion?(nil)
            return
        }
        let operation = request.operation
        hasAsked = true
        transport(request.encoded()) { [weak self] data in
            guard let self else { return }
            guard let reply = data.flatMap(IndicatorReply.decode) else {
                logger.error("The indicator request (\(operation.rawValue, privacy: .public)) got no reply.")
                apply(nil, to: operation)
                completion?(nil)
                return
            }
            apply(reply, to: operation)
            completion?(reply)
        }
    }

    /// Publish what a request's reply says. Only what differs is set, so a reply that changes nothing redraws
    /// nothing.
    ///
    /// - Parameters:
    ///   - reply: The reply, or `nil` when there was none.
    ///   - operation: What the request asked for: a list never sets ``failure``.
    private func apply(_ reply: IndicatorReply?, to operation: IndicatorRequest.Operation) {
        guard let reply else {
            publish(.unavailable, to: \.connection)
            publish(Self.updateNotice, to: \.notice)
            if operation != .list { failure = Self.updateNotice }
            return
        }
        publish(.connected, to: \.connection)
        publish(reply.engineRelease, to: \.sensorRelease)
        publish(reply.access, to: \.access)
        publish(reply.readOnly || reply.status == .readOnly, to: \.isReadOnly)
        publish(reply.notice, to: \.notice)
        publish(Dictionary(reply.problems.map { ($0.id, $0.reason) }) { first, _ in first }, to: \.problems)
        if let shipped = reply.baseline, !shipped.isIdentical(to: baseline) {
            baseline = shipped
            defaults.set(try? JSONEncoder().encode(shipped), forKey: Self.baselineCacheKey)
        }
        if reply.pack != pack {
            pack = reply.pack
            defaults.set(reply.pack?.sequence ?? 0, forKey: Self.packCacheKey)
        }
        /// An install says how it went where it was asked for (``installPack(_:completion:)``).
        if operation != .list, operation != .installPack {
            failure = reply.status == .ok ? nil
                : reply.failure ?? "The Security Extension answered “\(reply.status.rawValue)”."
        }
        if let offer = packOffer, offer.sequence <= (reply.pack?.sequence ?? 0) { packOffer = nil }
        publish(reply.unreadableCollections ?? [], to: \.unreadableCollections)
        /// The indicators and their collections change together, and are kept together.
        let next = IndicatorSet(reply)
        let cached = [Self.cacheKey, Self.collectionsCacheKey].allSatisfy { defaults.data(forKey: $0) != nil }
        guard !next.isIdentical(to: indicatorSet) || !cached else { return }
        if !next.collections.isIdentical(to: collections) { collections = next.collections }
        if !next.indicators.isIdentical(to: indicators) { indicators = next.indicators }
        defaults.set(try? JSONEncoder().encode(next.collections.all), forKey: Self.collectionsCacheKey)
        defaults.set(try? JSONEncoder().encode(next.indicators), forKey: Self.cacheKey)
    }

    /// Set a published value only when it differs, since setting one tells every view that watches the engine.
    ///
    /// - Parameters:
    ///   - value: The value.
    ///   - property: The published property.
    private func publish<Value: Equatable>(_ value: Value,
                                           to property: ReferenceWritableKeyPath<IndicatorEngine, Value>) {
        if self[keyPath: property] != value { self[keyPath: property] = value }
    }
}


// MARK: - Changes
public extension IndicatorEngine {
    /// Add indicators, or replace those with their identities, in their place (``IndicatorRequest/Operation/add``):
    /// a new indicator, a Duplicate, an import, or a 3.0 import offer.
    ///
    /// - Parameters:
    ///   - indicators: The indicators.
    ///   - completion: Called with the reply, or `nil`.
    func add(_ indicators: [Indicator], completion: ((IndicatorReply?) -> Void)? = nil) {
        send(IndicatorRequest(.add, indicators: indicators), completion: completion)
    }

    /// Change some fields of indicators the set has (``IndicatorRequest/Operation/update``): an edit.
    ///
    /// - Parameters:
    ///   - indicators: The indicators, edited.
    ///   - fields: The fields to take from them.
    ///   - completion: Called with the reply, or `nil`.
    func update(_ indicators: [Indicator], fields: [Indicator.EditableField],
                completion: ((IndicatorReply?) -> Void)? = nil) {
        send(IndicatorRequest(.update, indicators: indicators, fields: fields), completion: completion)
    }

    /// Make the Mac's set have an indicator as Settings' editor or a row left it. A new one is added. Otherwise only
    /// what changed from the copy the editor opened with is sent: its switch, then the editable fields that differ.
    /// So another writer's change to anything else, such as `macmonitor` turning it off while the editor was open,
    /// stays, and one removed meanwhile is refused rather than brought back.
    ///
    /// The switch goes first, and the fields only once it's taken. When the fields are refused, the switch is put
    /// back, so a refused change leaves the Mac's indicator as it was.
    ///
    /// - Parameters:
    ///   - edited: The indicator as edited. Its view switches are the user's (``IndicatorOverlay``), never sent.
    ///   - original: The indicator as the editor opened it, or `nil` for a new one.
    ///   - completion: Called once the Mac's set has it, with `nil`, or with why it doesn't, which is also
    ///     ``failure``. Called at once when nothing the Mac keeps changed.
    func change(_ edited: Indicator, from original: Indicator?, completion: @escaping (String?) -> Void = { _ in }) {
        let refusal: (IndicatorReply?) -> String? = { [weak self] reply in
            reply?.status == .ok ? nil : self?.failure ?? Self.updateNotice
        }
        guard let original else { return add([edited]) { completion(refusal($0)) } }
        let fields = original.changedFields(to: edited)
        let sendFields = { [weak self] (finished: @escaping (String?) -> Void) in
            guard !fields.isEmpty else { return finished(nil) }
            self?.update([edited], fields: fields) { finished(refusal($0)) }
        }
        guard edited.isEnabled != original.isEnabled else { return sendFields(completion) }
        setEnabled([edited.id], edited.isEnabled) { [weak self] reply in
            if let reason = refusal(reply) { return completion(reason) }
            sendFields { reason in
                guard let reason else { return completion(nil) }
                /// The switch goes back. The refusal stays the failure, whatever the reply to that says.
                self?.setEnabled([edited.id], original.isEnabled) { _ in
                    self?.failure = reason
                    completion(reason)
                }
            }
        }
    }

    /// - Parameters:
    ///   - ids: The indicators to remove.
    ///   - completion: Called with the reply, or `nil`.
    func remove(_ ids: [UUID], completion: ((IndicatorReply?) -> Void)? = nil) {
        send(IndicatorRequest(.remove, ids: ids), completion: completion)
    }

    /// - Parameters:
    ///   - ids: The indicators to turn on or off.
    ///   - enabled: On or off.
    ///   - completion: Called with the reply, or `nil`.
    func setEnabled(_ ids: [UUID], _ enabled: Bool, completion: ((IndicatorReply?) -> Void)? = nil) {
        send(IndicatorRequest(.setEnabled, ids: ids, enabled: enabled), completion: completion)
    }

    /// Make the set the indicators the Security Extension ships again (``IndicatorRequest/Operation/reset``): its
    /// own list, not this app's, which differs when the two are different builds.
    ///
    /// - Parameter completion: Called with the reply, or `nil`.
    func restoreDefaults(completion: ((IndicatorReply?) -> Void)? = nil) {
        send(IndicatorRequest(.reset), completion: completion)
    }

    // MARK: Packs

    /// Have the Security Extension look on GitHub for a newer indicator pack, and say what installing it would do
    /// (``IndicatorRequest/Operation/checkPack``). Nothing is installed. The set shown stays the Mac's: the answer is
    /// kept as ``packOffer``, and the set is asked for again, for what the look left the Security Extension knowing.
    ///
    /// - Parameter completion: Called on the main queue with how the look went.
    func lookForPack(completion: ((IndicatorPackLook) -> Void)? = nil) {
        guard let transport, !isLookingForPack else {
            completion?(.failed(transport == nil ? Self.updateNotice : "A look is already under way."))
            return
        }
        isLookingForPack = true
        transport(IndicatorRequest(.checkPack).encoded()) { [weak self] data in
            guard let self else { return }
            isLookingForPack = false
            let look: IndicatorPackLook
            if let preview = data.flatMap(IndicatorReply.decode) {
                if let offer = IndicatorPackOffer(preview, over: indicators, pack: pack) {
                    look = .newer(offer)
                } else if preview.status == .ok {
                    look = .upToDate
                } else {
                    look = .failed(preview.failure
                                   ?? "The Security Extension answered “\(preview.status.rawValue)”.")
                }
            } else {
                look = .failed(Self.updateNotice)
            }
            if case .newer(let offer) = look { packOffer = offer } else if look == .upToDate { packOffer = nil }
            refresh()
            completion?(look)
        }
    }

    /// Install the pack a look offered, and only that release: one that came out since is refused, to be looked at
    /// first (``IndicatorRequest/expecting``).
    ///
    /// - Parameters:
    ///   - offer: The pack that was offered.
    ///   - completion: Called on the main queue with `nil` once it's installed, else why it wasn't.
    func installPack(_ offer: IndicatorPackOffer, completion: @escaping (String?) -> Void) {
        send(IndicatorRequest(.installPack, expecting: offer.sequence)) { reply in
            guard let reply else { return completion(Self.updateNotice) }
            guard reply.status == .ok else {
                return completion(reply.failure ?? "The Security Extension answered “\(reply.status.rawValue)”.")
            }
            /// Nothing changed when the pack was installed meanwhile, by someone else or the daily look.
            completion(reply.changed ? nil : "There's no newer indicator pack to install.")
        }
    }

    /// Change what the Security Extension does about newer indicator packs, for every user of this Mac.
    ///
    /// - Parameter mode: The mode.
    func setPackMode(_ mode: IndicatorPackMode) {
        send(IndicatorRequest(.setPackMode, mode: mode))
    }

    /// Is the set Mac Monitor's own, as the Security Extension has them (``baseline``), whatever the view switches
    /// each indicator has?
    var isDefault: Bool {
        guard indicators.count == baseline.count else { return false }
        return zip(indicators, baseline).allSatisfy { mine, shipped in
            var mine = mine
            mine.copyViews(from: shipped)
            return mine == shipped
        }
    }
}
