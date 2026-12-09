//
//  CommandLineStreamSummaryTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/8/26.
//

import XCTest
import EndpointSecurity
@testable import SutroESFramework


// MARK: - macmonitor stream --summary, end to end
/// What a stream's summary says for each way it ends, against the in-process Security Extension: what stopped it,
/// whether the drain completed, and what it wrote and lost, including before it ends, as the watchdog and a second
/// signal write it.
final class CommandLineStreamSummaryTests: XCTestCase {
    private var savedMutes = SavedMuteSet(testing: MuteStore(directory: URL(fileURLWithPath: "/nonexistent")))
    private let utc = TextEventFormatter(timeZone: TimeZone(identifier: "UTC")!)
    /// A scope that suppresses nothing these events hold.
    private let nobody = PipelineScope(ancestry: [PipelineAncestor(pid: .max, groupID: 0, path: "/x/macmonitor")],
                                       includeSelf: false)

    override func setUpWithError() throws {
        try super.setUpWithError()
        savedMutes = SavedMuteSet(testing: try makeMuteStore())
    }

    /// Start a stream of exits.
    ///
    /// - Parameters:
    ///   - harness: The in-process Security Extension.
    ///   - limit: Its `--count`, if any.
    ///   - duration: Its `--for`, if any.
    /// - Returns: The stream.
    private func start(in harness: StreamHarness, limit: Int? = nil,
                       duration: TimeInterval? = nil) -> StreamCommandRun {
        let run = StreamCommandRun(harness: harness, formatter: .text(utc), scope: nobody, limit: limit)
        var invocation = StreamInvocation()
        invocation.events = [ES_EVENT_TYPE_NOTIFY_EXIT]
        (invocation.limit, invocation.duration) = (limit, duration)
        run.start(invocation)
        return run
    }

    /// Hand the stream's process client exit messages once it has started.
    ///
    /// - Parameters:
    ///   - sequences: Their `seq_num` and `global_seq_num`.
    ///   - harness: The harness.
    ///   - run: The stream.
    /// - Throws: An `XCTest` failure if no stream started.
    private func deliverExits(_ sequences: [UInt64], in harness: StreamHarness, to run: StreamCommandRun) throws {
        XCTAssertTrue(waitUntil { !run.diagnostics.all.isEmpty }, "The stream never started.")
        let client = try XCTUnwrap(harness.factories.last?.clients.first)
        sequences.forEach { client.deliver(sequencedMessage(ES_EVENT_TYPE_NOTIFY_EXIT, seq: $0, global: $0)) }
    }

    /// The stream's outcome, once it has one.
    ///
    /// - Parameter run: The stream.
    /// - Returns: The outcome.
    /// - Throws: An `XCTest` failure if there's none.
    private func outcome(of run: StreamCommandRun) throws -> StreamCommand.Outcome {
        XCTAssertTrue(waitUntil { !run.reported.isEmpty })
        return try XCTUnwrap(run.reported.first)
    }

    /// `--count` ends the stream drained, with what it wrote, the Security Extension's version and both times.
    func testACountIsADrainedEnd() throws {
        let harness = StreamHarness(savedMutes: savedMutes, serializer: MessageSerializer())
        let run = start(in: harness, limit: 2)
        try deliverExits([1, 2, 3], in: harness, to: run)
        let summary = run.command.summary(for: try outcome(of: run), signal: nil)
        XCTAssertEqual(summary.ending, .count)
        XCTAssertTrue(summary.drainCompleted)
        XCTAssertEqual(summary.exitStatus, 0)
        XCTAssertEqual(summary.counts.written, 2)
        XCTAssertEqual(summary.sensorVersion, harness.service.sensorVersion)
        XCTAssertNotNil(summary.sensorSummary)
        XCTAssertLessThanOrEqual(try XCTUnwrap(summary.startedAt), summary.endedAt)
    }

    /// `--for` ends the stream as a duration.
    func testADurationIsADrainedEnd() throws {
        let harness = StreamHarness(savedMutes: savedMutes, serializer: MessageSerializer())
        let run = start(in: harness, duration: 0.2)
        let summary = run.command.summary(for: try outcome(of: run), signal: nil)
        XCTAssertEqual(summary.ending, .duration)
        XCTAssertTrue(summary.drainCompleted)
    }

    /// A signal's stop that's answered is drained, exits by the signal, and counts the gaps it saw as losses.
    func testASignalStopIsDrained() throws {
        let harness = StreamHarness(savedMutes: savedMutes, serializer: MessageSerializer())
        let run = start(in: harness)
        try deliverExits([1, 2, 5], in: harness, to: run)
        XCTAssertTrue(waitUntil { run.output.lines.count == 3 })
        run.command.stop()
        let summary = run.command.summary(for: try outcome(of: run), signal: SIGINT)
        XCTAssertEqual(summary.ending, .signal)
        XCTAssertTrue(summary.drainCompleted)
        XCTAssertEqual(summary.exitStatus, 130)
        XCTAssertEqual(summary.counts.gaps, 2)
        let line = try jsonObject(summary.line) as NSDictionary
        XCTAssertEqual(line.value(forKeyPath: "stream_summary.lost.total") as? Int, 2)
    }

    /// Before the stream ends, as the watchdog or a second signal writes it, the summary has what was written so far
    /// and the drain didn't complete.
    func testAForcedExitIsUndrained() throws {
        let harness = StreamHarness(savedMutes: savedMutes, serializer: MessageSerializer())
        let run = start(in: harness)
        try deliverExits([1, 2], in: harness, to: run)
        XCTAssertTrue(waitUntil { run.command.summary(for: nil, signal: SIGINT).counts.written == 2 })
        let summary = run.command.summary(for: nil, signal: SIGINT)
        XCTAssertEqual(summary.ending, .signal)
        XCTAssertFalse(summary.drainCompleted)
        XCTAssertEqual(summary.exitStatus, 130)
        XCTAssertNil(summary.sensorSummary)
        run.command.stop()
        _ = try outcome(of: run)
    }

    /// A reader that went away, and a failure, leave the drain incomplete. A failure says why.
    func testAClosedPipeAndAFailureAreUndrained() throws {
        for (failure, ending) in [(StreamOutputError.closed, StreamEndSummary.Ending.outputClosed),
                                  (.failed(ENOSPC), .failed)] {
            let harness = StreamHarness(savedMutes: savedMutes, serializer: MessageSerializer())
            let run = start(in: harness)
            run.output.fail(with: failure)
            try deliverExits([1], in: harness, to: run)
            let summary = run.command.summary(for: try outcome(of: run), signal: nil)
            XCTAssertEqual(summary.ending, ending)
            XCTAssertFalse(summary.drainCompleted)
            XCTAssertEqual(summary.failure != nil, ending == .failed)
            XCTAssertEqual(summary.exitStatus, ending == .failed ? 74 : 0)
        }
    }

    /// A signal's stop whose answer doesn't come within its timeout, under a slow drain, still ended by the signal,
    /// undrained, and isn't a failure.
    func testASignalStopWithoutAnAnswerEndsByTheSignal() throws {
        let harness = StreamHarness(savedMutes: savedMutes, serializer: MessageSerializer(), holdsSyncs: true)
        let run = StreamCommandRun(harness: harness, formatter: .text(utc), scope: nobody,
                                   stopTimeout: .milliseconds(50))
        run.start()
        XCTAssertTrue(waitUntil { !run.diagnostics.all.isEmpty }, "The stream never started.")
        run.command.stop()
        XCTAssertEqual(try outcome(of: run), .failed(.noAnswer))
        let summary = run.command.summary(for: try outcome(of: run), signal: SIGTERM)
        XCTAssertEqual(summary.ending, .signal)
        XCTAssertNil(summary.failure)
        XCTAssertFalse(summary.drainCompleted)
        XCTAssertEqual(summary.exitStatus, 143)
        harness.factories.last?.clients.forEach { $0.releaseSyncs() }
    }

    /// A signal's stop for a stream the Security Extension never started is still a failure: it didn't answer.
    func testASignalBeforeTheStartIsAnsweredIsAFailure() throws {
        let service = SilentSecurityExtension()
        let run = StreamCommandRun(harness: nil, endpoint: service.endpoint, formatter: .text(utc), scope: nobody,
                                   stopTimeout: .milliseconds(50))
        run.start()
        run.command.stop()
        XCTAssertEqual(try outcome(of: run), .failed(.noAnswer))
        let summary = run.command.summary(for: try outcome(of: run), signal: SIGINT)
        XCTAssertEqual(summary.ending, .failed)
        XCTAssertEqual(summary.failure, CommandLineFailure.noAnswer.message)
        XCTAssertNil(summary.startedAt)
        XCTAssertEqual(summary.exitStatus, 130)
    }

    /// The summary's status and failure are those `macmonitor` exits with, after it adds the `sudo` hint.
    func testTheSummaryHasTheSudoHintsStatus() {
        let refused = StreamCommand.Outcome.failed(.refusedBeforeAnswer)
        let exiting = refused.exiting(arguments: ["stream"], isRoot: false)
        XCTAssertEqual(exiting, .failed(CommandLineFailure.refusedBeforeAnswer.suggestingSudo(arguments: ["stream"],
                                                                                             isRoot: false)))
        XCTAssertEqual(StreamEndSummary.exitStatus(for: exiting, signal: nil), CommandLineExit.noPermission.rawValue)
        XCTAssertEqual(refused.exiting(arguments: ["stream"], isRoot: true), refused)
        XCTAssertEqual(StreamCommand.Outcome.outputClosed.exiting(arguments: [], isRoot: false), .outputClosed)
    }

    /// A stream the Security Extension refuses never started: no Security Extension version, no start time.
    func testARefusedStreamNeverStarted() throws {
        let harness = StreamHarness(savedMutes: savedMutes, capacity: 0, serializer: MessageSerializer())
        let run = start(in: harness)
        let summary = run.command.summary(for: try outcome(of: run), signal: nil)
        XCTAssertEqual(summary.ending, .failed)
        XCTAssertEqual(summary.exitStatus, CommandLineExit.temporaryFailure.rawValue)
        XCTAssertNil(summary.startedAt)
        XCTAssertNil(summary.sensorVersion)
    }
}


// MARK: - A Security Extension that never answers
/// A Security Extension, in the test process, that takes every request and answers none, as one that hangs seems.
private final class SilentSecurityExtension: NSObject, NSXPCListenerDelegate, StreamProtocol {
    private let listener = NSXPCListener.anonymous()

    /// Start listening.
    override init() {
        super.init()
        listener.delegate = self
        listener.activate()
    }

    /// Where `macmonitor` connects.
    var endpoint: NSXPCListenerEndpoint {
        listener.endpoint
    }

    /// Accept every connection, exporting the stream interface.
    ///
    /// - Parameters:
    ///   - listener: The anonymous listener.
    ///   - connection: The new connection.
    /// - Returns: Always `true`.
    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        connection.exportedInterface = NSXPCInterface(with: StreamProtocol.self)
        connection.exportedObject = self
        connection.activate()
        return true
    }

    /// Take a stream request and never answer it.
    ///
    /// - Parameters:
    ///   - request: The request.
    ///   - reply: Its answer, never sent.
    func perform(_ request: Data, reply: @escaping (Data) -> Void) {}

    /// Take a mute request and never answer it.
    ///
    /// - Parameters:
    ///   - request: The request.
    ///   - reply: Its answer, never sent.
    func mutes(_ request: Data, reply: @escaping (Data) -> Void) {}

    /// Take an indicator request and never answer it.
    ///
    /// - Parameters:
    ///   - request: The request.
    ///   - reply: Its answer, never sent.
    func indicators(_ request: Data, reply: @escaping (Data) -> Void) {}
}
