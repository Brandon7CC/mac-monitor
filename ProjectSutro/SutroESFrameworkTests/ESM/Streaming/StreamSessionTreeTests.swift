//
//  StreamSessionTreeTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
import EndpointSecurity
@testable import SutroESFramework


// MARK: - Streams of a process tree
/// Pins `macmonitor stream --tree` on the Security Extension's side over a real NSXPC connection: a stream resolves
/// its roots to running processes, echoes its tree, delivers only the tree's events and counts the rest apart. A root
/// that isn't running is refused, and so is a tree stream without the lineage client.
final class StreamSessionTreeTests: XCTestCase {
    private var savedMutes = SavedMuteSet(testing: MuteStore(directory: URL(fileURLWithPath: "/nonexistent")))
    /// What the stream's tree reads from the system: nothing is running unless a test says so.
    private let table = FakeProcessTable()
    /// Makes the lineage client.
    private let lineageClients = FakeEndpointSecurityClientFactory()
    private lazy var monitor = LineageMonitor(lineage: ProcessLineage(), factory: lineageClients, running: { [] })

    /// A saved set in a fresh directory.
    ///
    /// - Throws: If the directory can't be created.
    override func setUpWithError() throws {
        try super.setUpWithError()
        savedMutes = SavedMuteSet(testing: try makeMuteStore())
    }

    /// A harness whose streams read ``table`` and have the lineage client, unless a test leaves it out.
    ///
    /// - Parameter lineage: Give the streams the lineage client?
    /// - Returns: The harness.
    private func makeHarness(lineage: Bool = true) -> StreamHarness {
        StreamHarness(savedMutes: savedMutes, lineage: lineage ? monitor : nil, treeReads: table.treeReads)
    }

    /// A stream request of exits without the saved mutes.
    ///
    /// - Parameter tree: The tree to follow, or `nil` for every process.
    /// - Returns: The request's JSON.
    private func stream(tree: StreamTree?) -> Data {
        StreamRequest(.stream, options: StreamOptions(events: ["ES_EVENT_TYPE_NOTIFY_EXIT"], appliesSavedMutes: false,
                                                      tree: tree)).encoded()
    }

    /// A tree stream echoes its tree and delivers only its members' events. The summary counts the rest apart. A
    /// stream without a tree echoes none and counts nothing outside one.
    func testATreeStreamEchoesItsTreeAndCountsWhatItLeftOut() throws {
        table.processes[TreeProcess.shell.pid] = (parent: 1, started: TreeProcess.shell.started)
        let harness = makeHarness()
        let reader = TestStreamReader()
        let connection = harness.connect(reader: reader)
        defer { connection.invalidate() }
        let tree = StreamTree(pids: [TreeProcess.shell.pid], programs: ["make"], parentage: .fork)
        let started = try XCTUnwrap(connection.send(stream(tree: tree)))
        XCTAssertEqual(started.status, .ok, started.problem ?? "")
        XCTAssertEqual(started.stream?.tree, tree)
        let client = try XCTUnwrap(harness.factories.first).client(.process)
        for (global, process) in zip(1..., [TreeProcess.outsider, .shell, .child, .outsider]) {
            client.deliver(message(ES_EVENT_TYPE_NOTIFY_EXIT, by: process, global: UInt64(global)))
        }
        XCTAssertTrue(waitUntil { reader.events == ["2", "3"] }, "\(reader.events)")
        let summary = try XCTUnwrap(connection.send(StreamRequest(.stop).encoded())?.summary)
        XCTAssertEqual(summary.outsideTree, 2)
        XCTAssertEqual(summary.captured, 2)
        XCTAssertEqual(summary.skippedWhilePaused, 0)
        XCTAssertTrue(waitUntil { !self.monitor.isRunning }, "The stream let the lineage client go")

        let everyone = harness.connect(reader: TestStreamReader())
        defer { everyone.invalidate() }
        XCTAssertNil(try XCTUnwrap(everyone.send(stream(tree: nil))?.stream).tree)
        XCTAssertNil(try XCTUnwrap(everyone.send(StreamRequest(.stop).encoded())?.summary).outsideTree)
    }

    /// A root that isn't running is invalid, in the reply's words, and nothing starts: no client, no slot. The
    /// connection may still stream.
    func testATreeOfAPIDNotRunningIsInvalid() throws {
        let harness = makeHarness()
        let connection = harness.connect(reader: TestStreamReader())
        defer { connection.invalidate() }
        let refused = try XCTUnwrap(connection.send(stream(tree: StreamTree(pids: [TreeProcess.shell.pid],
                                                                            parentage: .launchedByParent))))
        XCTAssertEqual(refused.status, .invalid)
        XCTAssertEqual(refused.problem, "No process 100 is running.")
        XCTAssertTrue(harness.factories.isEmpty)
        XCTAssertEqual(harness.service.slots.count, 0)
        XCTAssertFalse(monitor.isRunning)
        XCTAssertEqual(connection.send(stream(tree: nil))?.status, .ok)
    }

    /// Without the lineage client a tree can't be followed: the stream fails and says why, and frees its slot.
    func testATreeStreamWithoutTheLineageClientFails() throws {
        table.processes[TreeProcess.shell.pid] = (parent: 1, started: TreeProcess.shell.started)
        let harness = makeHarness(lineage: false)
        let connection = harness.connect(reader: TestStreamReader())
        defer { connection.invalidate() }
        let failed = try XCTUnwrap(connection.send(stream(tree: StreamTree(pids: [TreeProcess.shell.pid],
                                                                           parentage: .launchedByParent))))
        XCTAssertEqual(failed.status, .failed)
        XCTAssertEqual(failed.problem, """
            The stream follows a process tree, which needs the Security Extension's process tracker, and Endpoint \
            Security refused it.
            """)
        XCTAssertTrue(waitUntil { harness.service.slots.count == 0 })
    }
}
