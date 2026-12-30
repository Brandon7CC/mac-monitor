//
//  CommandLineStreamTreeTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
import EndpointSecurity
@testable import SutroESFramework


// MARK: - macmonitor stream --tree, end to end
/// Runs `macmonitor stream --tree` end to end, as ``CommandLineStreamTests`` does: batches that arrive before the
/// Security Extension's answer are held, unanswered, until it echoes the tree, and dropped with exit 69 when an older
/// one doesn't. The gaps the events outside the tree leave are never losses, and the banner and closing line name the
/// tree.
final class CommandLineStreamTreeTests: XCTestCase {
    private var savedMutes = SavedMuteSet(testing: MuteStore(directory: URL(fileURLWithPath: "/nonexistent")))
    /// What the stream's tree reads from the system: only the root runs.
    private let table = FakeProcessTable()
    /// Makes the lineage client.
    private let lineageClients = FakeEndpointSecurityClientFactory()
    private lazy var monitor = LineageMonitor(lineage: ProcessLineage(), factory: lineageClients, running: { [] })
    /// A scope that suppresses nothing these events hold.
    private let nobody = PipelineScope(ancestry: [PipelineAncestor(pid: .max, groupID: 0, path: "/x/macmonitor")],
                                       includeSelf: false)

    /// A saved set in a fresh directory, and a running root.
    ///
    /// - Throws: If the directory can't be created.
    override func setUpWithError() throws {
        try super.setUpWithError()
        savedMutes = SavedMuteSet(testing: try makeMuteStore())
        table.processes[100] = (parent: 1, started: TreeProcess.shell.started)
    }

    /// Start `macmonitor stream exit --no-mutes --tree 100` against an in-process Security Extension that builds real
    /// events and can follow a tree.
    ///
    /// - Parameters:
    ///   - release: The release a relay stands for, holding the answer to the stream request, or `nil` to connect
    ///     straight to the Security Extension.
    ///   - pids: The tree's roots.
    ///   - startTimeout: How long to wait for the answer.
    /// - Returns: The stream, the Security Extension's side, and the relay if there is one.
    private func startTree(through release: LegacyStreamHarness.Release? = nil, pids: [pid_t] = [100],
                           startTimeout: DispatchTimeInterval = .seconds(10),
                           onDiagnostic: ((String) -> Void)? = nil)
        -> (run: StreamCommandRun, harness: StreamHarness, relay: LegacyStreamHarness?) {
        let harness = StreamHarness(savedMutes: savedMutes, serializer: MessageSerializer(), lineage: monitor,
                                    treeReads: table.treeReads)
        let relay = release.map { LegacyStreamHarness(relayingTo: harness, as: $0, holdsStarts: true) }
        let run = StreamCommandRun(harness: harness, endpoint: relay?.endpoint,
                                   formatter: .jsonl([ExportEncoder(model: eventModel)]), scope: nobody,
                                   startTimeout: startTimeout, onDiagnostic: onDiagnostic)
        var invocation = StreamInvocation()
        invocation.events = [ES_EVENT_TYPE_NOTIFY_EXIT]
        invocation.appliesSavedMutes = false
        invocation.tree = StreamTree(pids: pids, parentage: .launchedByParent)
        run.start(invocation)
        addTeardownBlock { withExtendedLifetime((harness, relay)) {} }
        return (run, harness, relay)
    }

    /// Hand the stream exits while the answer to its request is held, one batch at a time.
    ///
    /// - Parameters:
    ///   - processes: The processes that exit, numbered from 1 by `global_seq_num`.
    ///   - harness: The Security Extension's side.
    ///   - relay: The relay holding the answer.
    ///   - run: The stream.
    /// - Throws: An `XCTest` failure if no stream started.
    private func deliverBeforeTheAnswer(_ processes: [TreeProcess], in harness: StreamHarness,
                                        relay: LegacyStreamHarness, to run: StreamCommandRun) throws {
        XCTAssertTrue(waitUntil { relay.heldStarts.all.count == 1 }, "The stream never started.")
        let client = try XCTUnwrap(harness.factories.last).client(.process)
        for (offset, process) in processes.enumerated() {
            client.deliver(message(ES_EVENT_TYPE_NOTIFY_EXIT, by: process, global: UInt64(offset + 1)))
            XCTAssertTrue(waitUntil { relay.receivedBatches.all.count == offset + 1 }, "No batch was sent.")
        }
        XCTAssertTrue(run.output.data.isEmpty, "Nothing is written before the answer.")
    }

    /// The `global_seq_num`s of the events written so far, without the process snapshots.
    ///
    /// - Parameter run: The stream.
    /// - Returns: Each event's, in order.
    private func written(by run: StreamCommandRun) -> [Int] {
        run.output.lines.compactMap { (try? jsonObject(Data($0.utf8)))?["global_seq_num"] as? Int }
    }

    /// Stop a stream and wait for its outcome.
    ///
    /// - Parameter run: The stream.
    private func stop(_ run: StreamCommandRun) {
        run.command.stop()
        XCTAssertTrue(waitUntil { !run.reported.isEmpty })
    }

    /// A 3.3.0 Security Extension ignores the tree and streams every process. A batch that came before its answer is
    /// never written, and the stream fails as one older than macmonitor, exit 69. It holds no stream's place.
    func testAnOlderSecurityExtensionWritesNothingAndExits69() throws {
        let (run, harness, relay) = startTree(through: .v3_3)
        let older = try XCTUnwrap(relay)
        try deliverBeforeTheAnswer([.outsider], in: harness, relay: older, to: run)
        older.heldStarts.all.forEach { $0() }
        XCTAssertTrue(waitUntil { !run.reported.isEmpty })
        guard case .failed(let failure)? = run.reported.first else { return XCTFail("\(run.reported)") }
        XCTAssertEqual(failure, .olderSecurityExtension)
        XCTAssertEqual(failure.exit.rawValue, 69)
        XCTAssertEqual(failure.message, """
            The Security Extension is older than macmonitor. Open Mac Monitor to finish updating its Security \
            Extension.
            """)
        XCTAssertTrue(run.output.data.isEmpty)
        XCTAssertEqual(run.diagnostics.all, [])
        XCTAssertTrue(waitUntil { harness.service.slots.count == 0 })
    }

    /// Batches that came before the answer are written once it echoes the tree, in the order they came, before any
    /// later batch.
    func testHeldBatchesAreWrittenInOrderOnceTheEchoArrives() throws {
        let (run, harness, relay) = startTree(through: .current)
        let current = try XCTUnwrap(relay)
        try deliverBeforeTheAnswer([.shell, .child], in: harness, relay: current, to: run)
        current.heldStarts.all.forEach { $0() }
        XCTAssertTrue(waitUntil { self.written(by: run).count == 2 }, "\(run.output.lines)")
        try XCTUnwrap(harness.factories.last).client(.process)
            .deliver(message(ES_EVENT_TYPE_NOTIFY_EXIT, by: .shell, global: 3))
        XCTAssertTrue(waitUntil { self.written(by: run).count == 3 }, "\(run.output.lines)")
        XCTAssertEqual(written(by: run), [1, 2, 3])
        stop(run)
        guard case .stopped? = run.reported.first else { return XCTFail("\(run.reported)") }
    }

    /// A batch that comes before the answer is answered only once it's written, so the Security Extension sends no
    /// more than its window of 4 batches meanwhile.
    ///
    /// - Throws: An `XCTest` failure if no stream started.
    func testHeldBatchesAreNotAnsweredUntilWritten() throws {
        let (run, harness, relay) = startTree(through: .current)
        let current = try XCTUnwrap(relay)
        XCTAssertTrue(waitUntil { current.heldStarts.all.count == 1 }, "The stream never started.")
        let client = try XCTUnwrap(harness.factories.last).client(.process)
        for global in 1...6 {
            client.deliver(message(ES_EVENT_TYPE_NOTIFY_EXIT, by: .shell, global: UInt64(global)))
            XCTAssertTrue(waitUntil { current.receivedBatches.all.count == min(global, 4) }, "No batch was sent.")
        }
        XCTAssertFalse(waitUntil(timeout: 0.5) {
            !current.answeredBatches.all.isEmpty || current.receivedBatches.all.count > 4
        }, "A batch was answered before it was written.")
        current.heldStarts.all.forEach { $0() }
        XCTAssertTrue(waitUntil { self.written(by: run).count == 6 }, "\(run.output.lines)")
        XCTAssertEqual(written(by: run), [1, 2, 3, 4, 5, 6])
        XCTAssertTrue(waitUntil { current.answeredBatches.all.count == current.receivedBatches.all.count })
        stop(run)
    }

    /// A batch held when the stream ends is answered once and never written: the tree refused, the start failed, no
    /// answer in time, or a stop that goes unanswered.
    ///
    /// - Throws: An `XCTest` failure if no stream started.
    func testABatchHeldWhenTheStreamEndsIsAnsweredOnceAndNotWritten() throws {
        let ends: [(name: String, release: LegacyStreamHarness.Release, pids: [pid_t], timeout: DispatchTimeInterval)]
        ends = [("tree refused", .v3_3, [100], .seconds(10)), ("start failed", .current, [999], .seconds(10)),
                ("start timed out", .current, [100], .seconds(1)), ("stopped", .current, [100], .seconds(10))]
        for end in ends {
            let (run, _, relay) = startTree(through: end.release, pids: end.pids, startTimeout: end.timeout)
            let held = try XCTUnwrap(relay).heldStarts
            XCTAssertTrue(waitUntil { held.all.count == 1 }, end.name)
            let answers = Recorded<Void>()
            run.command.receive(events: [Data("{}".utf8)]) { answers.append(()) }
            XCTAssertFalse(waitUntil(timeout: 0.2) { !answers.all.isEmpty }, "\(end.name): answered while held.")
            switch end.name {
            case "start timed out": break
            case "stopped": run.command.stop()
            default: held.all.forEach { $0() }
            }
            XCTAssertTrue(waitUntil { !run.reported.isEmpty && !answers.all.isEmpty }, end.name)
            XCTAssertFalse(waitUntil(timeout: 0.2) { answers.all.count > 1 }, "\(end.name): answered twice.")
            // The batch never came from the Security Extension, so its stop has nothing to drain and is answered.
            let failed = if case .failed? = run.reported.first { true } else { false }
            XCTAssertEqual(failed, end.name != "stopped", "\(end.name): \(run.reported)")
            XCTAssertTrue(run.output.data.isEmpty, end.name)
            XCTAssertFalse(run.diagnostics.all.contains { $0.contains("couldn't be read") }, end.name)
        }
    }

    /// A stop before the answer is answered: the Security Extension answers one only once every batch it sent is
    /// answered, so the held batches are answered when the stop is asked for. They're never written.
    ///
    /// - Throws: An `XCTest` failure if no stream started.
    func testAStopBeforeTheAnswerIsAnswered() throws {
        let (run, harness, relay) = startTree(through: .current)
        let current = try XCTUnwrap(relay)
        try deliverBeforeTheAnswer([.shell, .child], in: harness, relay: current, to: run)
        stop(run)
        guard case .stopped? = run.reported.first else { return XCTFail("\(run.reported)") }
        XCTAssertEqual(current.answeredBatches.all.count, current.receivedBatches.all.count)
        XCTAssertTrue(run.output.data.isEmpty)
    }

    /// The answer to the start that is handled after the stream has ended is ignored: no banner follows the closing
    /// line. The command's queue is held while both answers arrive, the stop's first.
    ///
    /// - Throws: An `XCTest` failure if no stream started.
    func testAnAnswerHandledAfterTheStreamEndedIsIgnored() throws {
        let gate = DispatchSemaphore(value: 0), held = Recorded<Void>()
        let (run, _, relay) = startTree(through: .current) { _ in
            guard held.all.isEmpty else { return }
            held.append(())
            gate.wait()
        }
        let current = try XCTUnwrap(relay)
        XCTAssertTrue(waitUntil { current.heldStarts.all.count == 1 }, "The stream never started.")
        run.command.stop()
        run.command.savedMutesChanged(Data())
        XCTAssertTrue(waitUntil { !held.all.isEmpty }, "The queue was never held.")
        XCTAssertFalse(waitUntil(timeout: 0.3) { !run.reported.isEmpty }, "Ended while its queue was held.")
        current.heldStarts.all.forEach { $0() }
        XCTAssertFalse(waitUntil(timeout: 0.3) { !run.reported.isEmpty }, "Ended while its queue was held.")
        gate.signal()
        XCTAssertTrue(waitUntil { !run.reported.isEmpty })
        guard case .stopped? = run.reported.first else { return XCTFail("\(run.reported)") }
        XCTAssertFalse(waitUntil(timeout: 0.3) { run.diagnostics.all.contains { $0.contains("Ctrl-C") } },
                       "\(run.diagnostics.all)")
    }

    /// A stream of every process writes and answers a batch that comes before the answer at once.
    ///
    /// - Throws: An `XCTest` failure if no stream started.
    func testAStreamOfEveryProcessAnswersABatchAtOnce() throws {
        let harness = StreamHarness(savedMutes: savedMutes, serializer: MessageSerializer())
        let relay = LegacyStreamHarness(relayingTo: harness, as: .current, holdsStarts: true)
        let run = StreamCommandRun(harness: harness, endpoint: relay.endpoint,
                                   formatter: .jsonl([ExportEncoder(model: eventModel)]), scope: nobody)
        var invocation = StreamInvocation()
        invocation.events = [ES_EVENT_TYPE_NOTIFY_EXIT]
        invocation.appliesSavedMutes = false
        run.start(invocation)
        XCTAssertTrue(waitUntil { relay.heldStarts.all.count == 1 }, "The stream never started.")
        try XCTUnwrap(harness.factories.last).client(.process)
            .deliver(message(ES_EVENT_TYPE_NOTIFY_EXIT, by: .shell, global: 1))
        XCTAssertTrue(waitUntil { relay.answeredBatches.all.count == 1 }, "macmonitor didn't answer.")
        XCTAssertEqual(written(by: run), [1])
        relay.heldStarts.all.forEach { $0() }
        stop(run)
    }

    /// The gaps the events outside the tree leave are never losses: no drop notice, and "lost 0". The closing line
    /// says how many were left out.
    func testATreeStreamsGapsAreNotLosses() throws {
        let (run, harness, _) = startTree()
        XCTAssertTrue(waitUntil { !run.diagnostics.all.isEmpty }, "The stream never started.")
        let client = try XCTUnwrap(harness.factories.last).client(.process)
        for (offset, process) in [TreeProcess.outsider, .shell, .outsider, .outsider, .child, .outsider].enumerated() {
            client.deliver(message(ES_EVENT_TYPE_NOTIFY_EXIT, by: process, global: UInt64(offset + 1)))
        }
        XCTAssertTrue(waitUntil { self.written(by: run).count == 2 }, "\(run.output.lines)")
        XCTAssertEqual(written(by: run), [2, 5])
        stop(run)
        XCTAssertEqual(run.diagnostics.all.count, 2, "\(run.diagnostics.all)")
        let banner = try XCTUnwrap(run.diagnostics.all.first)
        XCTAssertTrue(banner.hasPrefix("macmonitor: streaming 1 event for the tree of 100"), banner)
        XCTAssertTrue(banner.hasSuffix(", following Launched by parent, without the saved mutes. Press Ctrl-C to "
                                       + "stop."), banner)
        XCTAssertEqual(run.diagnostics.all.last, """
            macmonitor: wrote 2 events (4 outside the tree), lost 0 (0 by Endpoint Security, 0 while macmonitor was \
            behind).
            """)
    }

    /// The banner names each root, with its program's name when it can be read, each program whose launches start a
    /// tree, and the parents the trees follow. The closing line counts what was filtered and left out together.
    func testTheBannerNamesTheTree() {
        let me = getpid(), name = ProcessInfo.processInfo.processName
        XCTAssertEqual(StreamCommand.describe(StreamTree(pids: [me], parentage: .launchedByParent)),
                       " for the tree of \(me) (\(name)), following Launched by parent,")
        XCTAssertEqual(StreamCommand.describe(StreamTree(pids: [me, .max], programs: ["make"], parentage: .fork)),
                       " for the trees of \(me) (\(name)), \(Int32.max) and each new make, following fork parents,")
        XCTAssertEqual(StreamCommand.describe(StreamTree(programs: ["/usr/bin/make"], parentage: .launchedByParent)),
                       " for the trees of each new /usr/bin/make, following Launched by parent,")
        XCTAssertEqual(StreamCommand.writtenDetail(filtered: 3, outsideTree: 12),
                       " (3 filtered out, 12 outside the tree)")
        XCTAssertEqual(StreamCommand.writtenDetail(filtered: 0, outsideTree: nil), "")
    }
}
