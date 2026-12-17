//
//  CaptureTreeTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
import EndpointSecurity
@testable import SutroESFramework


// MARK: - A process tree in a capture session
/// Pins how a capture session follows a stream's process tree: a message outside it is counted once and never
/// serialized, field filtered or skipped. A tree session needs the lineage client, which tells the tree of forks,
/// execs and exits only while the session runs.
final class CaptureTreeTests: XCTestCase {
    private let factory = FakeEndpointSecurityClientFactory()
    private let emitted = EmittedEvents()
    /// The `global_seq_num` of every message the serializer was handed.
    private let serialized = Recorded<UInt64>()
    /// What the tree reads from the system: nothing is running unless a test says so.
    private let table = FakeProcessTable()
    /// Makes the lineage client.
    private let lineageClients = FakeEndpointSecurityClientFactory()
    private lazy var monitor = LineageMonitor(lineage: ProcessLineage(), factory: lineageClients, running: { [] })
    /// Writes each message's `global_seq_num`, and records it in ``serialized``.
    private lazy var recording = StubSerializer { [serialized] message, _ in
        serialized.append(message.pointee.global_seq_num)
        return Data("\(message.pointee.global_seq_num)".utf8)
    }

    /// A configuration that follows a tree.
    ///
    /// - Parameters:
    ///   - events: The events.
    ///   - filters: The field filters.
    ///   - tree: The tree: one rooted at ``TreeProcess/shell`` that reads ``table`` unless given.
    /// - Returns: The configuration.
    private func configuration(_ events: [es_event_type_t] = [ES_EVENT_TYPE_NOTIFY_CLOSE],
                               filters: Set<FieldFilter> = [], tree: ProcessTree? = nil) -> CaptureConfiguration {
        var configuration = CaptureConfiguration(events: events, label: "Test")
        configuration.fieldFilters = filters
        configuration.tree = tree ?? table.tree(roots: [.shell])
        return configuration
    }

    /// Hand the file client a close by a process.
    ///
    /// - Parameters:
    ///   - process: The closing process.
    ///   - modified: `es_event_close_t.modified`.
    ///   - number: Its `seq_num` and `global_seq_num`.
    private func deliverClose(by process: TreeProcess, modified: Bool = true, number: UInt64) {
        let close = closeMessage(modified: modified, seq: number, global: number)
        close.message.pointee.process = close.process(process)
        factory.client(.file).deliver(close)
    }

    /// Is a pid known to a tree?
    ///
    /// - Parameters:
    ///   - pid: The pid.
    ///   - tree: The tree.
    /// - Returns: Whether the tree has an entry for it.
    private func knows(_ pid: Int32, in tree: ProcessTree) -> Bool {
        tree.state.withLock { $0.entries[pid] != nil }
    }

    /// A message outside the tree is counted as outside and as a message, and nothing else, even when a field filter
    /// would also turn it away: it never reaches the serializer. The tree's members are filtered and built as before.
    func testOutsideMessagesNeverReachTheSerializerAndAreCountedApart() throws {
        let session = try makeSession(configuration(filters: [.modifiedCloses]), factory: factory,
                                      serializer: recording, lineage: monitor, emitted: emitted)
        session.isRecording = true
        deliverClose(by: .outsider, modified: false, number: 1)
        deliverClose(by: .outsider, number: 2)
        deliverClose(by: .shell, modified: false, number: 3)
        deliverClose(by: .child, number: 4)
        XCTAssertEqual(serialized.all, [4])
        XCTAssertEqual(emitted.globalSequences(of: .file), [4])
        XCTAssertEqual(session.outsideTreeMessages, 2)
        XCTAssertEqual(session.fieldFilteredMessages, 1)
        XCTAssertEqual(session.skippedMessages, 0)
        let file = try XCTUnwrap(session.statistics().first { $0.eventClass == .file })
        XCTAssertEqual(file.messages, 4)
        XCTAssertEqual(file.dropped, 0)
    }

    /// While paused, only the tree's messages are skipped: one outside it is never reported as lost.
    func testAPausedSessionCountsOnlyTreeMessagesAsSkipped() throws {
        let session = try makeSession(configuration(), factory: factory, serializer: recording, lineage: monitor)
        deliverClose(by: .outsider, number: 1)
        deliverClose(by: .shell, number: 2)
        deliverClose(by: .outsider, number: 3)
        deliverClose(by: .child, number: 4)
        XCTAssertEqual(session.skippedMessages, 2)
        XCTAssertEqual(session.outsideTreeMessages, 2)
        XCTAssertEqual(serialized.all, [])
    }

    /// A tree can't be followed without the lineage client's forks, so a tree session is refused when Endpoint
    /// Security refuses that client. Its own clients are never made.
    func testATreeSessionIsRefusedWithoutALineageClient() throws {
        let refused = LineageMonitor(lineage: ProcessLineage(),
                                     factory: FakeEndpointSecurityClientFactory(refusals: [0: .tooManyClients]),
                                     running: { [] })
        XCTAssertThrowsError(try makeSession(configuration(), factory: factory, lineage: refused)) {
            XCTAssertEqual($0 as? CaptureStartError, .lineageRefused)
        }
        XCTAssertTrue(factory.clients.isEmpty, "No Endpoint Security client of the session's was made")
        XCTAssertEqual(CaptureStartError.lineageRefused.clientResult, .internalSubsystem)
    }

    /// The lineage client tells the tree of forks while the session runs, so a daemon a member double forked is in
    /// before any lane sees it. Once the session stops, the tree is told nothing more.
    func testTheLineageClientTellsTheTreeOnlyWhileTheSessionRuns() throws {
        XCTAssertNil(monitor.acquire(), "Held by another session, so it outlives this one")
        let tree = table.tree(roots: [.shell])
        let session = try makeSession(configuration(tree: tree), factory: factory, serializer: recording,
                                      lineage: monitor)
        session.isRecording = true
        let lineage = lineageClients.clients[0]
        let daemon = TreeProcess(pid: 400, started: 4_000, parent: 100)
        lineage.deliver(forkMessage(of: daemon, by: .shell))
        var adopted = daemon
        adopted.parent = 1
        deliverClose(by: adopted, number: 1)
        XCTAssertEqual(serialized.all, [1])

        session.stop()
        XCTAssertTrue(monitor.isRunning)
        lineage.deliver(forkMessage(of: TreeProcess(pid: 500, started: 5_000, parent: 100), by: .shell))
        XCTAssertFalse(knows(500, in: tree))
        monitor.release()
    }

    /// A session that can't start stops telling its tree: when a client is refused, and when one can't subscribe.
    func testAFailedStartStopsTellingTheTree() throws {
        XCTAssertNil(monitor.acquire())
        let lineage = lineageClients.clients[0]
        let refusals: [(clients: FakeEndpointSecurityClientFactory, error: CaptureStartError)] = [
            (FakeEndpointSecurityClientFactory(refusals: [1: .tooManyClients]), .clientRefused(.file, .tooManyClients)),
            (FakeEndpointSecurityClientFactory(refusing: [1: [.subscribe]]), .subscriptionFailed(.file)),
        ]
        for (index, refusal) in refusals.enumerated() {
            let tree = table.tree(roots: [.shell])
            let following = configuration(tree: tree)
            XCTAssertThrowsError(try makeSession(following, factory: refusal.clients, lineage: monitor)) {
                XCTAssertEqual($0 as? CaptureStartError, refusal.error)
            }
            let pid = Int32(600 + index)
            lineage.deliver(forkMessage(of: TreeProcess(pid: pid, started: 6_000, parent: 100), by: .shell))
            XCTAssertFalse(knows(pid, in: tree), "Start failure \(index)")
        }
        XCTAssertTrue(monitor.isRunning, "Each failed start let the monitor go once")
        monitor.release()
        XCTAssertFalse(monitor.isRunning)
    }

    /// A member that was running before the capture has no exec in the trace. Its first event still owes the
    /// snapshots of its ancestors and its process, and an event outside the tree owes none.
    func testAMemberWhoseExecWasLeftOutStillOwesItsAncestorsSnapshots() throws {
        monitor.lineage.seed([(ProcessProgram(key: ProcessKey(pid: 100, pidversion: 1), path: "/bin/zsh"), 1)])
        let session = try makeSession(configuration([ES_EVENT_TYPE_NOTIFY_EXIT]), factory: factory,
                                      serializer: MessageSerializer(), lineage: monitor, emitted: emitted)
        session.isRecording = true
        factory.client(.process).deliver(message(ES_EVENT_TYPE_NOTIFY_EXIT, by: .outsider))
        XCTAssertEqual(emitted.all.count, 0)
        factory.client(.process).deliver(message(ES_EVENT_TYPE_NOTIFY_EXIT, by: .child))
        session.stop()
        let kinds = emitted.all.map { ProcessSnapshotRecord.read($0.json)?.process_snapshot.key ?? "event" }
        XCTAssertEqual(kinds, ["100.1", "200.2", "event"])
        XCTAssertEqual(session.outsideTreeMessages, 1)
    }

    /// A flow outside the tree is counted on the network lane and never built. A member's flow is. Each flow is two
    /// records: it opens and closes.
    func testAFlowOutsideTheTreeIsNeverBuilt() throws {
        let flows = FlowClientHarness()
        flows.reads.processes[300] = FakeFlowReads.Process(upid: 5_300, pidversion: 1)
        table.processes[300] = (parent: 1, started: 3_000)
        let events = [ES_EVENT_TYPE_NOTIFY_EXIT, MacMonitorEvent.new_flow.type]
        let session = try makeSession(configuration(events), factory: factory, flows: flows.client, lineage: monitor,
                                      emitted: emitted)
        session.isRecording = true
        XCTAssertTrue(flows.play(pid: 300))
        XCTAssertEqual(emitted.all.count, 0)
        XCTAssertTrue(flows.play(pid: 100))
        XCTAssertEqual(emitted.all.map(\.eventClass), [.network])
        XCTAssertEqual(session.outsideTreeMessages, 2)
        XCTAssertEqual(session.flowStatistics()?.records, 4)
    }
}
