//
//  StreamEndSummaryTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/8/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - A stream's summary line
/// The line `macmonitor stream --summary FILE` writes: its keys, its losses with and without the Security Extension's
/// answer, the exit status it reports, and that it follows the telemetry schema.
final class StreamEndSummaryTests: XCTestCase {
    /// 2026-12-08T17:04:31.250Z.
    private let ended = Date(timeIntervalSince1970: 1_796_749_471.25)
    private let counts = StreamPipeline.Counts(written: 40, filtered: 3, unreadable: 0, unchecked: 1, gaps: 5)
    private let answer = StreamSummary(captured: 52, delivered: 50, droppedByEndpointSecurity: 4,
                                       droppedWhileBehind: 2, skippedWhilePaused: 1, pauses: 1,
                                       fieldFiltered: ["ES_EVENT_TYPE_NOTIFY_CLOSE": 9])

    /// A summary that ended one way.
    ///
    /// - Parameters:
    ///   - ending: What ended it.
    ///   - drained: Did the drain complete?
    ///   - sensorSummary: The Security Extension's answer, if any.
    /// - Returns: The summary.
    private func summary(_ ending: StreamEndSummary.Ending, drained: Bool,
                         sensorSummary: StreamSummary? = nil) -> StreamEndSummary {
        StreamEndSummary(ending: ending, signal: nil, drainCompleted: drained, exitStatus: 0, failure: nil,
                         toolVersion: "3.4.0 (1)", sensorVersion: "3.4.0 (1)", startedAt: ended.addingTimeInterval(-60),
                         endedAt: ended, counts: counts, sensorSummary: sensorSummary)
    }

    /// The summary's line, parsed.
    ///
    /// - Parameter summary: The summary.
    /// - Returns: The object under `stream_summary`.
    /// - Throws: If the line isn't one JSON object with that key.
    private func body(of summary: StreamEndSummary) throws -> [String: Any] {
        let line = summary.line
        XCTAssertEqual(line.last, UInt8(ascii: "\n"))
        XCTAssertEqual(line.filter { $0 == UInt8(ascii: "\n") }.count, 1, "One line.")
        let object = try jsonObject(line)
        XCTAssertEqual(object[TelemetrySchema.versionKey] as? String, TelemetrySchema.version)
        return try XCTUnwrap(object[StreamEndSummary.key] as? [String: Any])
    }

    /// A drained stream says so, with the Security Extension's counts by cause and a total that's the larger of
    /// those and the gaps seen.
    func testADrainedStream() throws {
        let body = try body(of: summary(.count, drained: true, sensorSummary: answer))
        XCTAssertEqual(body["ended_by"] as? String, "count")
        XCTAssertEqual(body["drain_completed"] as? Bool, true)
        XCTAssertEqual(body["exit_status"] as? Int, 0)
        XCTAssertEqual(body["started_at"] as? String, "2026-12-08T17:03:31.250Z")
        XCTAssertEqual(body["ended_at"] as? String, "2026-12-08T17:04:31.250Z")
        XCTAssertEqual(body["events"] as? [String: Int], ["written": 40, "filtered": 3, "unreadable": 0,
                                                          "unchecked": 1])
        XCTAssertEqual(body["lost"] as? [String: Int], ["total": 7, "by_endpoint_security": 4, "while_behind": 2,
                                                        "while_paused": 1, "pauses": 1])
        XCTAssertEqual(body["field_filtered"] as? [String: Int], ["ES_EVENT_TYPE_NOTIFY_CLOSE": 9])
        XCTAssertNil(body["network"])
        XCTAssertNil(body["signal"])
        XCTAssertNil(body["failure"])
    }

    /// Without the Security Extension's answer the drain didn't complete, and the losses are only the gaps seen.
    func testAnUndrainedStreamHasOnlyTheGaps() throws {
        let body = try body(of: summary(.signal, drained: false))
        XCTAssertEqual(body["drain_completed"] as? Bool, false)
        XCTAssertEqual(body["lost"] as? [String: Int], ["total": 5])
        XCTAssertNil(body["field_filtered"])
    }

    /// Flow losses are written once the stream recorded flows.
    func testFlowLosses() throws {
        var flows = answer
        flows.networkSocketsLost = 2
        let body = try body(of: summary(.duration, drained: true, sensorSummary: flows))
        XCTAssertEqual(body["network"] as? [String: Int], ["sockets_lost": 2, "flows_over_budget": 0])
    }

    /// The exit status is the signal trap's: by the signal, else the failure's, else 0.
    func testExitStatus() {
        let failure = CommandLineFailure(.ioError, "Standard output can't be written.")
        XCTAssertEqual(StreamEndSummary.exitStatus(for: .stopped(nil), signal: SIGINT), 130)
        XCTAssertEqual(StreamEndSummary.exitStatus(for: nil, signal: SIGTERM), 143)
        XCTAssertEqual(StreamEndSummary.exitStatus(for: .failed(failure), signal: nil), 74)
        XCTAssertEqual(StreamEndSummary.exitStatus(for: .outputClosed, signal: nil), 0)
        XCTAssertEqual(StreamEndSummary.exitStatus(for: .stopped(nil), signal: nil), 0)
    }

    /// Every shape of the line follows the schema's `stream_summary_record`, and the validator picks that definition
    /// by its key.
    func testTheLineFollowsTheSchema() throws {
        let validator = try generatedValidator()
        var full = summary(.signal, drained: true, sensorSummary: answer)
        full.sensorSummary?.networkFlowsOverBudget = 1
        full.signal = SIGINT
        var failed = summary(.failed, drained: false)
        (failed.failure, failed.sensorVersion, failed.startedAt) = ("The Security Extension went away.", nil, nil)
        for each in [full, failed, summary(.outputClosed, drained: false)] {
            XCTAssertEqual(validator.issues(inRecord: each.line), [], String(decoding: each.line, as: UTF8.self))
        }
        let unknown = Data(#"{"stream_summary":{"ended_by":"bored"},"telemetry_version":"1.4.0"}"#.utf8)
        XCTAssertFalse(validator.issues(inRecord: unknown).isEmpty)
    }
}
