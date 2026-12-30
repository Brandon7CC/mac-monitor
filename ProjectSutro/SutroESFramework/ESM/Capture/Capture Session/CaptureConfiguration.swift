//
//  CaptureConfiguration.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 10/4/26.
//

import Foundation
import EndpointSecurity


// MARK: - Configuration
/// What a ``CaptureSession`` subscribes to, mutes, leaves out, and evaluates.
public struct CaptureConfiguration {
    /// The events to subscribe to. Only the NOTIFY events Mac Monitor models (`supportedEvents`) are kept, and the
    /// network flow events (``MacMonitorEvent``) on a session that can record them. Anything else (an AUTH event, an
    /// unknown name read as `ES_EVENT_TYPE_LAST`) is left out and logged.
    public var events: [es_event_type_t]
    /// The path mutes for every client: the saved mute set, or none. Endpoint Security's own default mutes come with
    /// each new client either way.
    public var mutes = MuteList()
    /// Mute this process on every client, as eslogger mutes itself, so that what the session's own process does (such
    /// as spooling events to disk) never feeds back into the capture.
    public var mutesSelf: Bool = true
    /// The field filters every lane checks before it builds an event. None unless set: `SensorService` and
    /// `StreamSession` set it.
    public var fieldFilters: Set<FieldFilter> = []
    /// The indicators every lane stamps the events it builds with (``Message/indicators``), in place before any
    /// message. `nil`, the default, evaluates nothing, so events carry no verdicts. `SensorService` and
    /// `StreamSession` set it.
    public var indicators: CompiledIndicators?
    /// The most open chains the session's sequences hold together (``SessionChains``): Mac Monitor's session's by
    /// default, and a quarter of it for a `macmonitor stream`, which `StreamSession` sets.
    public var chainBudget = SessionChains.sessionBudget
    /// Scan the written files the session's closes name, and the scripts its execs run, with Apple's XProtect rules
    /// (``FileScanner``), and put what each scan finds on its close or exec (``YaraScan``). Only while the session
    /// subscribes to closes or execs. Off unless set.
    public var scansWrittenFiles = false
    /// The most events a lane's hold keeps in line behind held ones (``EventHold/maxLine``): Mac Monitor's 4,096 by
    /// default, and fewer for a `macmonitor stream`, which `StreamSession` sets so that a line sent at once fits.
    var holdLine = EventHold.defaultMaxLine
    /// Can scanning be turned on and off while the session runs (``CaptureSession/setScansWrittenFiles(_:)``)? Mac
    /// Monitor's session can, from Settings. A stream's can't.
    public var scanningCanChange = false
    /// Keep the path of a network flow's URL (``NetworkFlowEvent``)? Without it a URL ends at its host and port. On
    /// unless set.
    public var recordsURLPaths = true
    /// Names the session in the log, such as "Mac Monitor".
    public var label: String
    /// The process tree a `macmonitor stream --tree` follows. Every lane leaves out the messages of processes outside
    /// it, before it builds anything. `nil`, the default, follows none, as Mac Monitor's own session does. A session
    /// with a tree needs the lineage client (``CaptureStartError/lineageRefused``).
    var tree: ProcessTree?
    
    /// - Parameters:
    ///   - events: The events to subscribe to.
    ///   - label: Names the session in the log.
    public init(events: [es_event_type_t] = defaultEventSubscriptions, label: String) {
        self.events = events
        self.label = label
    }
}


// MARK: - Events
/// One event leaving a capture session.
public struct CapturedEvent {
    /// The event's JSON serialization of `Message`, as Mac Monitor receives it.
    public let json: Data
    /// The client that delivered it.
    public let eventClass: EventClass
}


// MARK: - Start errors
/// Why a capture session couldn't start. Every client it had created is deleted by then.
public enum CaptureStartError: Error, Equatable {
    /// `es_new_client` refused the client for a class, such as when the system has too many clients.
    case clientRefused(EventClass, NewClientResult)
    /// `es_subscribe` failed for a class's client.
    case subscriptionFailed(EventClass)
    /// A session that follows a process tree has no lineage client, such as when Endpoint Security refused it.
    case lineageRefused
    
    /// The `start` reply for Mac Monitor: the refusal, or `.internalSubsystem` for a failed subscription (as before)
    /// or a tree without a lineage client.
    public var clientResult: NewClientResult {
        switch self {
        case .clientRefused(_, let result):
            return result
        case .subscriptionFailed, .lineageRefused:
            return .internalSubsystem
        }
    }
}
