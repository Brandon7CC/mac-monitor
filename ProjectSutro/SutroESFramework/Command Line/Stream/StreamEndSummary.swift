//
//  StreamEndSummary.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/8/26.
//

import Foundation


// MARK: - A stream's end, for a program
/// What `macmonitor stream --summary FILE` writes as the stream ends: one line of JSON that says how the stream
/// ended, whether its drain completed, and what it wrote and lost. It follows the telemetry schema's
/// `stream_summary_record` definition.
///
/// The drain completed when the Security Extension answered the stop, which it does only once every event captured
/// before the stop is written. A stream the watchdog or a second signal ends, a reader that went away, and a failure
/// all leave it incomplete. Without the Security Extension's answer, the losses are only the gaps `macmonitor` saw.
public struct StreamEndSummary: Equatable, Sendable {
    /// What ended a stream.
    public enum Ending: String, CaseIterable, Sendable {
        /// It wrote its `--count` of events.
        case count
        /// It ran for its `--for` time.
        case duration
        /// A signal, such as Ctrl-C's `SIGINT`.
        case signal
        /// The reader closed standard output.
        case outputClosed = "output_closed"
        /// It couldn't start, couldn't write, or the Security Extension went away.
        case failed
    }

    /// The key the summary's line has, which no event's record does.
    public static let key = "stream_summary"
    /// The name of the definition the summary's line follows, in the telemetry schema's `$defs`.
    public static let definition = "stream_summary_record"

    /// What ended the stream.
    public var ending: Ending
    /// The signal that stopped it, if one did.
    public var signal: Int32?
    /// Was every event captured before the stop written?
    public var drainCompleted: Bool
    /// The status `macmonitor` exits with.
    public var exitStatus: Int32
    /// Why the stream failed, if it did.
    public var failure: String?
    /// `macmonitor`'s version.
    public var toolVersion: String
    /// The Security Extension's version, once it answered the stream's request.
    public var sensorVersion: String?
    /// When the Security Extension started the stream, if it did.
    public var startedAt: Date?
    /// When the stream ended.
    public var endedAt: Date
    /// What the pipeline did with the events it received.
    public var counts: StreamPipeline.Counts
    /// The Security Extension's answer to the stop, if it came with one.
    public var sensorSummary: StreamSummary?

    /// The losses, by cause where the Security Extension counted them.
    ///
    /// - Returns: The total, which is never less than the gaps `macmonitor` saw, and the Security Extension's counts.
    var lost: [String: Int] {
        guard let summary = sensorSummary else { return ["total": Int(clamping: counts.gaps)] }
        return ["total": Int(clamping: StreamCommand.losses(seen: counts.gaps, summary: summary).total),
                "by_endpoint_security": summary.droppedByEndpointSecurity, "while_behind": summary.droppedWhileBehind,
                "while_paused": summary.skippedWhilePaused, "pauses": summary.pauses]
    }

    /// The summary as one line of JSON with its keys sorted, ending in a newline.
    public var line: Data {
        var body: [String: Any] = [
            "ended_by": ending.rawValue, "drain_completed": drainCompleted, "exit_status": Int(exitStatus),
            "macmonitor_version": toolVersion, "ended_at": Self.time(endedAt), "lost": lost,
            "events": ["written": counts.written, "filtered": counts.filtered, "unreadable": counts.unreadable,
                       "unchecked": counts.unchecked]
        ]
        body["signal"] = signal.map { Int($0) }
        body["failure"] = failure
        body["security_extension_version"] = sensorVersion
        body["started_at"] = startedAt.map(Self.time)
        body["field_filtered"] = sensorSummary?.fieldFiltered
        if let summary = sensorSummary, summary.networkSocketsLost != nil || summary.networkFlowsOverBudget != nil {
            body["network"] = ["sockets_lost": summary.networkSocketsLost ?? 0,
                               "flows_over_budget": summary.networkFlowsOverBudget ?? 0]
        }
        let line: [String: Any] = [Self.key: body, TelemetrySchema.versionKey: TelemetrySchema.version]
        /// Every value is a string, number, Boolean or dictionary of them, so serialization can't fail.
        let data = (try? JSONSerialization.data(withJSONObject: line, options: [.sortedKeys, .withoutEscapingSlashes]))
            ?? Data()
        return data + Data("\n".utf8)
    }

    /// A time as the summary writes it: UTC, to the millisecond.
    ///
    /// - Parameter date: The time.
    /// - Returns: Such as "2026-12-08T17:04:31.250Z".
    static func time(_ date: Date) -> String {
        date.formatted(Date.ISO8601FormatStyle(includingFractionalSeconds: true))
    }

    /// The status `macmonitor stream` exits with, as `macmonitor`'s signal trap decides it: by the signal that
    /// stopped it, else with the failure's status, else 0.
    ///
    /// - Parameters:
    ///   - outcome: How the stream ended, or `nil` when `macmonitor` exits before it ends.
    ///   - signal: The signal that stopped it, if one did.
    /// - Returns: The status.
    public static func exitStatus(for outcome: StreamCommand.Outcome?, signal: Int32?) -> Int32 {
        if let signal { return 128 + signal }
        if case .failed(let failure) = outcome { return failure.exit.rawValue }
        return CommandLineExit.success.rawValue
    }
}
