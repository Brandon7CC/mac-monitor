//
//  StreamProtocol.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 10/5/26.
//

import Foundation


// MARK: - StreamProtocol
/// Exported by the Security Extension (sensor) to `macmonitor`, and only on connections pinned to `macmonitor`'s code
/// signature (``SensorListenerRouter``). Each request is decided by the caller's effective user and
/// ``CommandLineAccess``: root may always stream and change mutes and indicators.
///
/// A connection streams at most once. A ``StreamRequest/Kind-swift.enum/stream`` request starts the connection's own
/// capture session (one Endpoint Security client per event class), whose events arrive through the
/// ``StreamReaderProtocol`` `macmonitor` exports. `macmonitor` replies to each batch once it has written it, which is
/// the stream's back-pressure. The stream ends with a ``StreamRequest/Kind-swift.enum/stop`` request or with the
/// connection.
///
/// Requests and replies are versioned JSON, like ``MuteRequest``.
@objc public protocol StreamProtocol {
    /// Answer one request.
    ///
    /// - Parameters:
    ///   - request: A JSON encoded ``StreamRequest``, at most ``StreamRequest/maximumSize`` bytes.
    ///   - reply: A JSON encoded ``StreamReply``.
    func perform(_ request: Data, reply: @escaping (Data) -> Void)
    
    /// Read or change the saved mute set, as Mac Monitor does through ``SensorProtocol/mutes(_:reply:)``. Root may
    /// always change it.
    ///
    /// - Parameters:
    ///   - request: A JSON encoded ``MuteRequest`` (at most ``MuteLimits/maxFileBytes``).
    ///   - reply: A JSON encoded ``MuteReply``.
    func mutes(_ request: Data, reply: @escaping (Data) -> Void)
    
    /// Read or change the Mac's indicator set, as Mac Monitor does through
    /// ``SensorProtocol/indicators(_:reply:)``. Root may always change it.
    ///
    /// - Parameters:
    ///   - request: A JSON encoded ``IndicatorRequest`` (at most ``IndicatorLimits/maxFileBytes``).
    ///   - reply: A JSON encoded ``IndicatorReply``.
    func indicators(_ request: Data, reply: @escaping (Data) -> Void)
}


// MARK: - Request
/// A request from `macmonitor` to the Security Extension, as JSON over XPC.
///
/// **Versions:** a field added later is optional and keeps the version, so an older Security Extension ignores it and
/// a newer one reads its absence as the old behavior. Renaming or removing a field, or changing what one means, bumps
/// ``currentVersion``. A Security Extension answers a newer version, or a kind it doesn't know, with
/// ``StreamReply/Status-swift.enum/unsupported`` and its own version, so `macmonitor` can say which side is out of
/// date (``XPCRequest``).
public struct StreamRequest: XPCRequest, Equatable, Sendable {
    /// The version of requests and replies this build sends and understands.
    public static let currentVersion: Int = 1
    /// The largest request the Security Extension reads. A stream request names at most
    /// ``StreamPlan/maximumEvents`` events, well under this.
    public static let maximumSize: Int = 64 * 1024
    /// What the request is, for messages.
    public static let noun = "stream request"
    
    /// What to do.
    public enum Kind: String, Codable, CaseIterable, Sendable {
        /// Reply with the Security Extension's version, and do nothing else.
        case hello
        /// Start the connection's stream with ``StreamRequest/options``.
        case stream
        /// Stop the stream: no new events, every event already captured is delivered, and the reply carries the
        /// ``StreamSummary``.
        case stop
        /// Reply with a ``SensorReport``, and change nothing. Any `macmonitor` may ask, root or not: it's what
        /// `macmonitor status` reads. A Security Extension older than 3.1.0 answers that it doesn't know the kind.
        case status
        /// Have the Security Extension look up Mac Monitor's latest release, as Mac Monitor's Check for Updates does,
        /// and reply with an ``UpdateCheck``. Any `macmonitor` may ask, root or not: nothing is installed. A Security
        /// Extension older than 3.2.0 answers that it doesn't know the kind.
        case updateCheck
    }
    
    /// The request's version.
    public var version: Int
    /// What to do.
    public var kind: Kind
    /// The stream to start, for ``Kind-swift.enum/stream``.
    public var options: StreamOptions?
    
    /// - Parameters:
    ///   - kind: What to do.
    ///   - options: The stream to start, for ``Kind-swift.enum/stream``.
    public init(_ kind: Kind, options: StreamOptions? = nil) {
        version = Self.currentVersion
        self.kind = kind
        self.options = options
    }
    
    /// Read the version, then the kind as a name, so a newer request is reported as unsupported rather than as
    /// malformed.
    ///
    /// - Parameter decoder: The decoder.
    /// - Throws: ``XPCRequestError`` for a version below 1 or newer than this build's, or an unknown kind, or a
    ///   `DecodingError`.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        (version, kind) = try Self.header(of: container, version: .version, name: .kind)
        options = try container.decodeIfPresent(StreamOptions.self, forKey: .options)
    }
}


// MARK: - Options
/// The stream a ``StreamRequest/Kind-swift.enum/stream`` request asks for, before the Security Extension validates it
/// (``StreamPlan``).
public struct StreamOptions: Codable, Equatable, Sendable {
    /// `ES_EVENT_TYPE_NOTIFY_*` names, and the network flow events' (``MacMonitorEvent``). None means Mac Monitor's
    /// default subscriptions, which have no flows.
    public var events: [String] = []
    /// Apply the saved mute set, and follow its changes? `macmonitor stream --no-mutes` sends `false`.
    public var appliesSavedMutes: Bool = true
    /// ``FieldFilter`` wire names to apply. Missing means a 3.0.0 request: no field filters, and default events
    /// without those that are default only with one. `macmonitor` 3.1.0 and later always sends it.
    public var fieldFilters: [String]? = nil
    /// Scan the stream's written files and the scripts its execs run with Apple's XProtect rules (``YaraScan``)?
    /// `macmonitor stream --yara-scan` sends `true`. Missing means `false`, as from a `macmonitor` before 3.3.0.
    public var scansWrittenFiles: Bool = false
    /// Keep the paths of the flows' URLs? `macmonitor stream --no-url-paths` sends `false`. Missing means `true`.
    public var recordsURLPaths: Bool = true
    /// Stream only the events of these process trees (`macmonitor stream --tree`). Missing means every process, as
    /// from a `macmonitor` before 3.4.0. An older Security Extension ignores it, so `macmonitor` checks the echo
    /// (``StreamStarted/tree``) before it writes anything.
    public var tree: StreamTree? = nil
}


extension StreamOptions {
    /// Missing events mean the defaults, and missing `appliesSavedMutes` means `true`: a stream applies the saved set
    /// unless it says otherwise. Missing `fieldFilters` stays `nil`: a 3.0.0 request. Missing `scansWrittenFiles`
    /// means `false`, missing `recordsURLPaths` means `true`, and a missing `tree` stays `nil`.
    ///
    /// - Parameter decoder: The decoder.
    /// - Throws: A `DecodingError` for a field of the wrong type.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        events = try container.decodeIfPresent([String].self, forKey: .events) ?? []
        appliesSavedMutes = try container.decodeIfPresent(Bool.self, forKey: .appliesSavedMutes) ?? true
        fieldFilters = try container.decodeIfPresent([String].self, forKey: .fieldFilters)
        scansWrittenFiles = try container.decodeIfPresent(Bool.self, forKey: .scansWrittenFiles) ?? false
        recordsURLPaths = try container.decodeIfPresent(Bool.self, forKey: .recordsURLPaths) ?? true
        tree = try container.decodeIfPresent(StreamTree.self, forKey: .tree)
    }
}


// MARK: - Process tree
/// The process trees a stream follows: each root's tree, and the tree of each new launch of a program. A request's
/// tree is checked by ``StreamPlan`` and its roots are resolved to running processes before the stream starts. The
/// Security Extension echoes it in ``StreamStarted/tree``.
public struct StreamTree: Codable, Equatable, Sendable {
    /// The pids of the running processes whose trees it follows (`--tree`).
    public var pids: [Int32] = []
    /// The names or paths of the programs whose new launches start trees (`--tree-process`). A value with a `/` is a
    /// path.
    public var programs: [String] = []
    /// Which parents it follows, as a ``ProcessTree/Parentage`` raw value: `launched_by_parent`, or `fork` for
    /// `--fork-tree`. A Security Extension refuses one it doesn't know as unsupported.
    public var parentage: String = ProcessTree.Parentage.launchedByParent.rawValue
}


extension StreamTree {
    /// - Parameters:
    ///   - pids: The pids of the running processes whose trees it follows.
    ///   - programs: The names or paths of the programs whose new launches start trees.
    ///   - parentage: Which parents it follows.
    init(pids: [Int32] = [], programs: [String] = [], parentage: ProcessTree.Parentage) {
        self.init(pids: pids, programs: programs, parentage: parentage.rawValue)
    }

    /// Which parents it follows, or `nil` for a name this build doesn't know.
    var followed: ProcessTree.Parentage? {
        ProcessTree.Parentage(rawValue: parentage)
    }
}

