//
//  StreamPlan.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 10/5/26.
//

import Foundation
import EndpointSecurity


// MARK: - Stream plan
/// A validated ``StreamOptions``: the stream a `macmonitor` session may start.
///
/// The Security Extension builds one from every stream request, and only ever subscribes to its events, so a stream
/// can only ever hold NOTIFY events Mac Monitor models (`supportedEvents`) and the network flow events
/// (``MacMonitorEvent``), never an AUTH event, which a capture session never answers. `macmonitor` checks the same
/// rules first, for friendlier errors.
public struct StreamPlan: Equatable {
    /// The most event names a request may carry, duplicates included.
    public static let maximumEvents: Int = 256
    /// The most roots a request's tree may name (`--tree`), duplicates included.
    public static let maximumTreeRoots: Int = 16
    /// The most programs a request's tree may name (`--tree-process`), duplicates included.
    public static let maximumTreePrograms: Int = 16
    
    /// The events to subscribe to, each once, in the order they were named.
    public let events: [es_event_type_t]
    /// Apply the saved mute set, and follow its changes?
    public let appliesSavedMutes: Bool
    /// The field filters to apply, only those on subscribed events, or `nil` for a 3.0.0 request that named none.
    public let fieldFilters: Set<FieldFilter>?
    /// Scan the stream's written files and the scripts its execs run with Apple's XProtect rules, while it subscribes
    /// to closes or execs?
    public var scansWrittenFiles = false
    /// Keep the paths of the stream's flows' URLs?
    public var recordsURLPaths = true
    /// The process trees to follow, or `nil` to stream every process. The roots aren't known to be running yet:
    /// ``StreamSession`` resolves them.
    public var tree: StreamTree? = nil
}


extension StreamPlan {
    /// Validate a request's options.
    ///
    /// No events means the defaults: with the close a field filter keeps modified-only, or, for a 3.0.0 request
    /// (no ``StreamOptions/fieldFilters``), without the events that are default only with a filter.
    ///
    /// - Parameter options: The options.
    /// - Throws: ``XPCRequestError/invalid(_:)`` for more than ``maximumEvents`` event or filter names, a name that
    ///   isn't a NOTIFY event Mac Monitor models on this Mac, two filters on one event, or a tree of the wrong shape
    ///   (``tree(checking:)``). ``XPCRequestError/unsupported(_:)`` for a field filter or a tree's parentage this
    ///   build doesn't know.
    public init(_ options: StreamOptions) throws(XPCRequestError) {
        guard options.events.count <= Self.maximumEvents else {
            throw .invalid("""
                The request names \(options.events.count) events. A stream can name at most \(Self.maximumEvents).
                """)
        }
        let events = options.events.isEmpty
            ? (options.fieldFilters == nil ? defaultEventSubscriptionsWithoutFieldFilters : defaultEventSubscriptions)
            : try Self.events(named: options.events)
        var filters: Set<FieldFilter>?
        if let names = options.fieldFilters { filters = try Self.fieldFilters(named: names, over: events) }
        self.init(events: events, appliesSavedMutes: options.appliesSavedMutes, fieldFilters: filters,
                  scansWrittenFiles: options.scansWrittenFiles, recordsURLPaths: options.recordsURLPaths,
                  tree: try options.tree.map(Self.tree(checking:)))
    }

    /// Check a request's tree for its shape. Whether its roots are running is the session's to say.
    ///
    /// - Parameter tree: The tree the request names.
    /// - Returns: The tree.
    /// - Throws: ``XPCRequestError/invalid(_:)`` for more than ``maximumTreeRoots`` roots or ``maximumTreePrograms``
    ///   programs, a root pid of 1 or below, an empty program, or a tree with neither roots nor programs.
    ///   ``XPCRequestError/unsupported(_:)`` for a parentage this build doesn't know: a newer `macmonitor`.
    static func tree(checking tree: StreamTree) throws(XPCRequestError) -> StreamTree {
        guard tree.pids.count <= maximumTreeRoots else {
            throw .invalid("""
                The request names \(tree.pids.count) tree roots. A stream can name at most \(maximumTreeRoots).
                """)
        }
        guard tree.programs.count <= maximumTreePrograms else {
            throw .invalid("""
                The request names \(tree.programs.count) tree programs. A stream can name at most \
                \(maximumTreePrograms).
                """)
        }
        if let pid = tree.pids.first(where: { $0 <= 1 }) {
            throw .invalid("A tree can't start from pid \(pid). Its roots are pids above 1.")
        }
        if tree.programs.contains(where: \.isEmpty) { throw .invalid("The request names an empty tree program.") }
        guard !tree.pids.isEmpty || !tree.programs.isEmpty else {
            throw .invalid("The request's tree names no process and no program.")
        }
        guard tree.followed != nil else {
            throw .unsupported("""
                \(tree.parentage) isn't a parentage this Security Extension knows. Open Mac Monitor to finish updating.
                """)
        }
        return tree
    }
    
    /// The events a request names.
    ///
    /// - Parameter names: `ES_EVENT_TYPE_NOTIFY_*` names.
    /// - Returns: The events, each once, in the order first named.
    /// - Throws: ``XPCRequestError/invalid(_:)`` for a name that isn't a NOTIFY event Mac Monitor models on this Mac.
    private static func events(named names: [String]) throws(XPCRequestError) -> [es_event_type_t] {
        let supported = supportedEventsByName()
        var events: [es_event_type_t] = [], seen = Set<UInt32>()
        for name in names {
            guard let event = supported[name] else {
                throw .invalid("\(name) isn't an event macmonitor can stream on this Mac.")
            }
            if seen.insert(event.rawValue).inserted { events.append(event) }
        }
        return events
    }
    
    /// The field filters a request names, on the events it streams.
    ///
    /// - Parameters:
    ///   - names: ``FieldFilter`` wire names.
    ///   - events: The events the stream subscribes to.
    /// - Returns: The filters whose event is among `events`.
    /// - Throws: ``XPCRequestError/invalid(_:)`` for more than ``maximumEvents`` names or two filters on one event,
    ///   ``XPCRequestError/unsupported(_:)`` for a name this build doesn't know: a newer `macmonitor`.
    static func fieldFilters(named names: [String],
                             over events: [es_event_type_t]) throws(XPCRequestError) -> Set<FieldFilter> {
        guard names.count <= maximumEvents else {
            throw .invalid("""
                The request names \(names.count) field filters. A stream can name at most \(maximumEvents).
                """)
        }
        var filters = Set<FieldFilter>(), filtered = Set<UInt32>()
        for name in names {
            guard let filter = FieldFilter(rawValue: name) else {
                throw .unsupported("""
                    \(name) isn't a field filter this Security Extension knows. Open Mac Monitor to finish updating.
                    """)
            }
            guard filters.insert(filter).inserted else { continue }
            guard filtered.insert(filter.event.rawValue).inserted else {
                throw .invalid("The request names two field filters on \(eventTypeToString(from: filter.event)).")
            }
        }
        let subscribed = Set(events.map(\.rawValue))
        return filters.filter { subscribed.contains($0.event.rawValue) }
    }
    
    /// Every event a stream may subscribe to: the NOTIFY events Mac Monitor models on this Mac, then the network flow
    /// events. `macmonitor stream all` names them all.
    static var streamableEvents: [es_event_type_t] {
        supportedEvents + MacMonitorEvent.allCases.map(\.type)
    }

    /// Every event a stream may subscribe to (``streamableEvents``), by its `ES_EVENT_TYPE_NOTIFY_*` name or its own.
    ///
    /// - Returns: The events by name.
    static func supportedEventsByName() -> [String: es_event_type_t] {
        Dictionary(streamableEvents.map { (eventTypeToString(from: $0), $0) }, uniquingKeysWith: { first, _ in first })
    }
}
