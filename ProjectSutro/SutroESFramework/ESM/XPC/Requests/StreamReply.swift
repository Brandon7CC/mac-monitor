//
//  StreamReply.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 10/5/26.
//

import Foundation


// MARK: - Reply
/// The Security Extension's answer to a ``StreamRequest``.
///
/// Every field but the version, status and Security Extension version may be missing, and an unknown status reads as
/// ``Status-swift.enum/unsupported`` (``XPCFailureStatus``), so a newer Security Extension's reply still reads. A field
/// added later must be optional for the same reason.
public struct StreamReply: XPCReply, Equatable, Sendable {
    /// How the request went.
    public enum Status: String, Codable, Sendable, XPCFailureStatus {
        /// Done.
        case ok
        /// Not a stream request, too large, or asking for a stream that can't be.
        case invalid
        /// A newer request than this Security Extension understands.
        case unsupported
        /// The caller may not do this: it isn't root, and ``CommandLineAccess`` doesn't allow it.
        case refused
        /// The connection has already streamed: one stream a connection.
        case alreadyStreaming
        /// ``SensorXPC/maxCommandLineStreams`` streams are already running.
        case sessionLimit
        /// Endpoint Security refused a client: the system has too many.
        case clientLimit
        /// Endpoint Security refused a client: the Security Extension lacks Full Disk Access.
        case notPermitted
        /// Endpoint Security refused the stream for another reason.
        case failed
    }
    
    /// The newest request version the Security Extension understands (``StreamRequest/currentVersion``).
    public var version: Int = StreamRequest.currentVersion
    /// How the request went.
    public var status: Status
    /// What went wrong, as a sentence, for every status but ``Status-swift.enum/ok``.
    public var problem: String?
    /// The Security Extension's version, such as "3.0.0 (1)".
    public var sensorVersion: String
    /// The stream that started, for a stream request.
    public var stream: StreamStarted?
    /// What the stream delivered and lost, for a stop request.
    public var summary: StreamSummary?
    /// What the Security Extension says of itself, for a status request. `nil` from one older than 3.1.0.
    public var report: SensorReport? = nil
    /// How the look up of Mac Monitor's latest release went, for an update check request. `nil` from a build that
    /// doesn't update itself, as a Community build doesn't.
    public var update: UpdateCheck? = nil
}


// MARK: - Started
/// The stream a ``StreamRequest/Kind-swift.enum/stream`` request started.
public struct StreamStarted: Codable, Equatable, Sendable {
    /// The `ES_EVENT_TYPE_NOTIFY_*` names subscribed, in order.
    public var events: [String]
    /// How many saved mutes apply, or `nil` for a stream without them (`--no-mutes`).
    public var savedMutes: Int?
    /// The ``FieldFilter`` wire names applied, sorted: those asked for whose event is subscribed. Set, possibly empty,
    /// by a Security Extension 3.1.0 or later for a request that sent ``StreamOptions/fieldFilters``. `nil` from an
    /// older one, or for a 3.0.0 request.
    public var fieldFilters: [String]? = nil
    /// Why the stream records no network flows though it asked for them: the kernel's network statistics couldn't be
    /// read. The flow events are then left out of ``events``. `nil` otherwise, and from an older Security Extension.
    public var networkProblem: String? = nil
    /// The process trees the stream follows, its roots resolved to running processes, for a request that named
    /// ``StreamOptions/tree``. `nil` otherwise, and from a Security Extension older than 3.4.0, which streams every
    /// process.
    public var tree: StreamTree? = nil
}


// MARK: - Summary
/// What a stream delivered and lost, as the Security Extension counted it when it stopped.
///
/// `macmonitor` counts every `global_seq_num` gap it sees. Of those, ``droppedByEndpointSecurity`` were lost before
/// they reached the Security Extension, and the rest while `macmonitor` was behind: dropped with the buffer full
/// (``droppedWhileBehind``), or skipped while capture was paused (``skippedWhilePaused``). Messages a field filter
/// left out (``fieldFiltered``) leave gaps too, but are neither drops nor losses.
public struct StreamSummary: Codable, Equatable, Sendable {
    /// Events the Security Extension serialized for the stream.
    public var captured: Int
    /// Events in batches `macmonitor` replied to.
    public var delivered: Int
    /// Messages Endpoint Security dropped before handing them to the stream's clients.
    public var droppedByEndpointSecurity: Int
    /// Events dropped with the stream's buffer full.
    public var droppedWhileBehind: Int
    /// Messages the stream's clients were handed while capture was paused, and skipped.
    public var skippedWhilePaused: Int
    /// How many times capture paused until `macmonitor` caught up.
    public var pauses: Int
    /// Messages the stream's field filters left out, by `ES_EVENT_TYPE_*` name: never lost, and never in
    /// ``skippedWhilePaused``. `nil` for a 3.0.0 request, or from an older Security Extension.
    public var fieldFiltered: [String: Int]? = nil
    /// Sockets the kernel couldn't tell the stream's network lane of, and flows past its rate budget, which have no
    /// records and no sequence numbers, so they're never in ``droppedByEndpointSecurity`` or a gap. `nil` for a stream
    /// that recorded no flows, or from an older Security Extension.
    public var networkSocketsLost: Int? = nil, networkFlowsOverBudget: Int? = nil
    /// Messages and flows left out because their process was outside the stream's process tree: never lost, and never
    /// in ``skippedWhilePaused`` or ``fieldFiltered``. `nil` for a stream without a tree, or from an older Security
    /// Extension.
    public var outsideTree: Int? = nil
}
