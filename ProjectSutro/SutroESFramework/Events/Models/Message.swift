//
//  Message.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 10/6/22.
//

import Foundation
import EndpointSecurity
import OSLog


/// Models an [`es_message_t`](https://developer.apple.com/documentation/endpointsecurity/es_message_t)  which describes an
/// emitted security event from Endpoint Security.
///
/// Events are emitted by Endpoint Security based on **event subscriptions**. Each message holds exactly one event, as
/// its ``event``: an ``EventType`` case carrying that event's payload. For example:
/// * ``EventType/exec(_:)`` carries a ``ProcessExecEvent``, which notifies us of processes being executed
/// * ``EventType/iokit_open(_:)`` carries an ``IOKitOpenEvent``, which notifies us when an IOKit device has been
///   opened
///
public struct Message: Codable, IdentityHashable {
    public var id = UUID.buffered()
    
    /// Version and sequence
    public var version, schema_version: Int
    public var seq_num, global_seq_num: Int?
    
    /// Time
    public var time: String
    public var mach_time: Int64
    public var message_darwin_time: Date = Date()
    
    /// Platform -- Mac Monitor enrichment
    public var macOS: String
    /// System Integrity Protection's status on the Mac that recorded the event (``SIPStatus``), or `nil` when the
    /// trace didn't record it.
    public var sip_status: String?
    /// Which start of the Mac the event is from (``BootSession``), or `nil` when the trace didn't record it.
    public var boot_session_uuid: String?
    public var sensor_id: String
    
    /// Initiating process
    public var process: Process
    
    /// The thread that took the action, or `nil` when Endpoint Security names none.
    public var thread: Thread?
    
    /// Event
    /// The message's payload: the ``EventType`` case for its event type, or ``EventType/unknown``.
    public var event: EventType
    public var event_type: Int
    /// @note Mac Monitor enrichment
    public var es_event_type: String = ""
    
    /// Action
    public var action_type: Int
    /// `ES_ACTION_TYPE_AUTH` vs. `ES_ACTION_TYPE_NOTIFY`
    public var action_type_string: String = ""
    public var action: ActionResultWrapper
    
    /// "context" will be a context item independent of `target_path`
    /// /// @note Mac Monitor enrichment
    public var context: String?
    
    /// `target_path` represents a path "targeted" by some ES event. For example,
    /// * ``MMapEvent`` events will have the `target_path` field set for their `path`
    /// * ``ProcessExecEvent`` events will have the `target_path` field set for their `process_path`
    /// * Similarly, for events like ``TargetFileEvent`` the `target_path` will be set for the file's destination path.
    /// > Not all events will have this populated. For example, it doesn't make sense for ``IOKitOpenEvent`` events to have a target path.
    /// /// @note Mac Monitor enrichment
    public var target_path: String?

    /// The indicators the Security Extension found the event matches as it captured it, or `nil` when nothing
    /// evaluated it: an older Security Extension, or a trace that doesn't carry verdicts. A list that can't be read
    /// decodes as `nil` (``IndicatorVerdicts``). It and ``indicators_undetermined`` are declared last, so these two
    /// are the last keys on the wire.
    public var indicators: IndicatorVerdicts?
    /// The indicators the Security Extension couldn't rule out for the event, beside ``indicators``: `nil` when it
    /// decided every one, or nothing evaluated the event. A list that can't be read decodes as `nil`
    /// (``UndeterminedIndicators``), and a decoder from before 3.1 ignores the key.
    public var indicators_undetermined: UndeterminedIndicators?


    // MARK: - Message init
    /// This Mac's macOS version as events carry it: `ProcessInfo`'s version string without "Version ", for example
    /// `27.0.1 (Build 26A434)`.
    ///
    /// About 1 µs per call, so a capture session reads it once (``MessageSerializer``) rather than once per event.
    ///
    /// - Returns: The version.
    static func currentMacOSVersion() -> String {
        String(ProcessInfo.processInfo.operatingSystemVersionString.trimmingPrefix("Version "))
    }
    
    /// Model an Endpoint Security message, with Mac Monitor's enrichment.
    ///
    /// - Parameters:
    ///   - rawMessage: The message. Only read during the call.
    ///   - sensorID: The Sensor ID to stamp on the event.
    ///   - macOS: The macOS version to stamp on the event.
    ///   - sipStatus: System Integrity Protection's status to stamp on the event.
    ///   - bootSession: The boot session's identifier to stamp on the event.
    init(
        from rawMessage: UnsafePointer<es_message_t>,
        sensorID: String = "SENSOR-ID-NOT-SET",
        macOS: String = Message.currentMacOSVersion(),
        sipStatus: SIPStatus? = SIPStatus.current,
        bootSession: String? = BootSession.current
    ) {
        let message: es_message_t = rawMessage.pointee
        
        /// Version and sequence
        self.version = Int(message.version)
        self.schema_version = ESLogger.schemaVersion
        seq_num = version >= 2 ? Int(message.seq_num) : nil
        global_seq_num = version >= 4 ? Int(message.global_seq_num) : nil
        
        /// Time
        self.time = ESLogger.time(message.time)
        self.mach_time = Int64(message.mach_time)
        self.message_darwin_time = ProcessHelpers.timespecToTimestamp(timespec: message.time)
        
        /// Platform -- Mac Monitor enrichment
        self.sensor_id = sensorID
        self.macOS = macOS
        self.sip_status = sipStatus?.rawValue
        self.boot_session_uuid = bootSession
        
        /// Initiating process
        self.process = Process(from: message.process.pointee, version: version)
        
        /// Thread
        self.thread = Thread.of(message)
        
        /// Event
        self.event = EventType.from(rawMessage: rawMessage)
        self.event_type = Int(message.event_type.rawValue)
        
        /// Action
        self.action_type = Int(message.action_type.rawValue)
        self.action = ActionResultWrapper(from: message)
        
        /// Mac Monitor enrichment: `es_event_type`, `action_type_string`, `context` and `target_path`.
        enrich()
        deriveExecutableAge()
        deriveProcessAges()
        deriveBundleAges()
    }
}


// MARK: - Mac Monitor enrichment
/// A model whose Mac Monitor enrichment is a function of its Endpoint Security fields.
///
/// The Security Extension derives it as it models each event. A trace that doesn't carry it (eslogger's) gets it
/// derived the same way when it's read back (``TraceImporter``), for every conforming value in the event.
public protocol ESEnrichable {
    /// Derive Mac Monitor's fields from the Endpoint Security ones.
    mutating func enrich()
}

extension Message: ESEnrichable {
    /// Derive the event's name, the action type's name, and the event's context and target path. A Mac Monitor
    /// event's number and name come from its payload (``nameMacMonitorEvent()``).
    ///
    /// The "context" is a context item independent of `target_path`, the path "targeted" by the event. See
    /// ``EventType/summary(initiatingPath:)``.
    public mutating func enrich() {
        if case .unknown = event {
            es_event_type = "NOT MAPPED"
        } else if event.isNetworkFlow {
            nameMacMonitorEvent()
        } else {
            es_event_type = eventTypeToString(from: es_event_type_t(rawValue: UInt32(truncatingIfNeeded: event_type)))
        }
        /// `ES_ACTION_TYPE_AUTH` vs. `ES_ACTION_TYPE_NOTIFY`
        action_type_string = Self.actionTypeNames.name(of: action_type)
        (context, target_path) = event.summary(initiatingPath: process.executable?.path ?? "")
    }
    
    /// Derive an exec's ``ProcessExecEvent/executable_age_ms`` from the message's time, unless it has one. Not part
    /// of ``enrich()``: a trace's message gets its time after it's decoded (``TraceImporter/message(from:)``).
    mutating func deriveExecutableAge() {
        guard case .exec(var exec) = event, exec.executable_age_ms == nil,
              let birth = exec.target.executable?.stat.st_birthtimespec, birth.tv_sec > 0 else { return }
        let born = Date(timeIntervalSince1970: TimeInterval(birth.tv_sec) + TimeInterval(birth.tv_nsec) / 1e9)
        exec.executable_age_ms = Self.milliseconds(from: born, to: message_darwin_time)
        event = .exec(exec)
    }

    /// Derive a launch item's bundle ages (``LaunchItemBundle/age_ms``) from the message's time: its own bundle's and
    /// its app's, for `btm_launch_item_add` and `btm_launch_item_remove`. A bundle that has an age keeps it, and one
    /// whose birth time is unknown gets none. Not part of ``enrich()``, like ``deriveExecutableAge()``.
    mutating func deriveBundleAges() {
        switch event {
        case .btm_launch_item_add(var add):
            add.item.deriveBundleAges(at: message_darwin_time)
            event = .btm_launch_item_add(add)
        case .btm_launch_item_remove(var remove):
            remove.item.deriveBundleAges(at: message_darwin_time)
            event = .btm_launch_item_remove(remove)
        default:
            return
        }
    }

    /// Derive every process's ``Process/process_age_ms`` from the message's time: the initiating process's, and every
    /// one the event carries (``EventType/forEachProcess(_:)``). A process that has an age keeps it, and one whose
    /// start time is unknown (`tv_sec` 0 or less) gets none. Not part of ``enrich()``, like
    /// ``deriveExecutableAge()``.
    mutating func deriveProcessAges() {
        let time = message_darwin_time
        Self.deriveAge(of: &process, at: time)
        event.forEachProcess { Self.deriveAge(of: &$0, at: time) }
    }

    /// Fill in what an older Security Extension leaves out of an event Mac Monitor receives over XPC: an exec's or a
    /// fork's launched-by parent (``resolveLaunchedByParent(by:path:)``), and every process's age, which a 3.0.0
    /// Security Extension doesn't send (``deriveProcessAges()``). What the event carries is kept, but for a create's
    /// or a rename's target path in the spelling 3.0 gave it (``respellDestination()``).
    ///
    /// - Parameter path: Names a process's executable from its pid and, when known, its token: ``ProcessPath/live``.
    mutating func completeReceived(path: (Int32, AuditToken?) -> String?) {
        resolveLaunchedByParent(by: .app, path: path)
        deriveProcessAges()
        respellDestination()
    }

    /// Write a create's or a rename's target path, and its context, again from its destination when the path holds
    /// "\/". From 1.9 until 3.1 a new path's directory and file name were joined that way (`/tmp\/a.txt`), and a
    /// 3.0 Security Extension and an export made before 3.1 still say so: left alone, an indicator or a filter on
    /// `target_path` reads a path no file has, so `CONTAINS "/__pycache__/"` misses `__pycache__\/x.pyc`. A path
    /// that really holds the two characters is written the same again.
    mutating func respellDestination() {
        switch event {
        case .create, .rename:
            guard target_path?.contains("\\/") == true else { return }
            (context, target_path) = event.summary(initiatingPath: process.executable?.path ?? "")
        default:
            return
        }
    }

    /// Derive a process's ``Process/process_age_ms``, unless it has one or its start time is unknown.
    ///
    /// - Parameters:
    ///   - process: The process.
    ///   - time: The message's time.
    private static func deriveAge(of process: inout Process, at time: Date) {
        let start = process.start_time
        guard process.process_age_ms == nil, start.tv_sec > 0 else { return }
        let started = Date(timeIntervalSince1970: TimeInterval(start.tv_sec) + TimeInterval(start.tv_usec) / 1e6)
        process.process_age_ms = milliseconds(from: started, to: time)
    }

    /// Whole milliseconds between two times, rounded: negative when `end` is before `start`.
    ///
    /// - Parameters:
    ///   - start: The earlier time: a birth or a start.
    ///   - end: The later time: the message's.
    /// - Returns: The milliseconds.
    static func milliseconds(from start: Date, to end: Date) -> Int {
        Int((end.timeIntervalSince(start) * 1000).rounded())
    }
}


// MARK: - Names of constants
/// The names Mac Monitor gives the values of an Endpoint Security enum or a family of Darwin constants, which it
/// writes in a `*_string` field beside the number: `reason_string`, `type_string`, `member_string`.
///
/// Before 3.0.0 Mac Monitor wrote the names of Open Directory values in place of the numbers, so it also reads those
/// events back (``rawValue(of:)``).
struct ConstantNames {
    /// The name of each value.
    let names: [Int: String]
    /// The name of a value `names` doesn't have.
    let unknown: String
    
    /// The name of a value.
    ///
    /// - Parameter rawValue: The value.
    /// - Returns: Its name, or ``unknown``.
    func name(of rawValue: Int) -> String {
        names[rawValue] ?? unknown
    }
    
    /// The value a name stands for.
    ///
    /// - Parameter name: A name ``name(of:)`` returns.
    /// - Returns: The value, or `nil` for ``unknown`` and any other name.
    func rawValue(of name: String) -> Int? {
        names.first { $0.value == name }?.key
    }

    /// Each value's name, in value order, without ``unknown``.
    var named: [String] {
        var seen = Set<String>()
        return names.sorted { $0.key < $1.key }.map(\.value).filter { seen.insert($0).inserted }
    }

    /// Every name ``name(of:)`` returns: each value's, in value order, then ``unknown``.
    var all: [String] {
        named.contains(unknown) ? named : named + [unknown]
    }
}

extension ConstantNames {
    /// Name values in the order a `switch` lists them: of two names for one value (`AF_UNIX` and `AF_LOCAL`), the
    /// first wins, as the first of two `case`s does.
    ///
    /// - Parameters:
    ///   - names: Each value and its name.
    ///   - unknown: The name of a value `names` doesn't have.
    init<T: BinaryInteger>(_ names: KeyValuePairs<T, String>, unknown: String = "UNKNOWN") {
        self.init(names: Dictionary(names.map { (Int($0.key), $0.value) }) { first, _ in first }, unknown: unknown)
    }
}

extension Message {
    /// The names of `es_action_type_t`'s values.
    static let actionTypeNames = ConstantNames([
        ES_ACTION_TYPE_AUTH.rawValue: "ES_ACTION_TYPE_AUTH", ES_ACTION_TYPE_NOTIFY.rawValue: "ES_ACTION_TYPE_NOTIFY",
    ], unknown: "UNKNOWN_ACTION")
}
