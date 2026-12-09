//
//  ProcessTreePerformanceTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
import EndpointSecurity
@testable import SutroESFramework


// MARK: - Process tree benchmarks
/// Times a stream's tree: a capture lane's check of each event (`capture.tree.check.*`), and the lineage client's
/// notes of forks and exits (`lineage.tree.note`).
final class ProcessTreePerformanceTests: PerformanceTestCase {
    /// How many events or messages each run checks or notes.
    private let count = 1_000
    /// A process started after the stream began.
    private let late: UInt64 = 2_000_000_000
    /// The root, `--tree 100`.
    private let root = TreeProcess(pid: 100, started: 500)

    /// Check events of one process many times.
    ///
    /// - Parameters:
    ///   - name: The benchmark's name.
    ///   - process: The events' process.
    ///   - admitted: Is it in the tree?
    /// - Throws: A failure when a check answered otherwise, or the error writing the results.
    private func check(_ name: String, _ process: TreeProcess, admitted: Bool) throws {
        let tree = FakeProcessTable().tree(roots: [root])
        let event = message(ES_EVENT_TYPE_NOTIFY_OPEN, by: process).raw
        _ = tree.admits(event)
        try benchmark(name, operations: count * 10) {
            for _ in 0..<(count * 10) where tree.admits(event) != admitted {
                throw BenchmarkFailure("A check answered \(!admitted)")
            }
        }
    }

    /// A member's event: one lock and one probe.
    func testCheckAMember() throws {
        try check("capture.tree.check.member", TreeProcess(pid: 200, started: late, parent: root.pid), admitted: true)
    }

    /// An outsider judged before.
    func testCheckAnOutsider() throws {
        try check("capture.tree.check.outsider", TreeProcess(pid: 300, started: late, parent: 1), admitted: false)
    }

    /// A lane's check of a known process, member or outsider, allocates nothing. Counted only in an optimized build,
    /// which `test-performance.sh` makes.
    func testACheckOfAKnownProcessAllocatesNothing() throws {
        try XCTSkipUnless(AllocationCounter.isAvailable, "libmalloc has no malloc_logger")
        let tree = FakeProcessTable().tree(roots: [root])
        let events = [TreeProcess(pid: 200, started: late, parent: root.pid), TreeProcess(pid: 300, started: late)]
            .map { message(ES_EVENT_TYPE_NOTIFY_OPEN, by: $0).raw }
        events.forEach { _ = tree.admits($0) }
        XCTAssertEqual(AllocationCounter.counting { events.forEach { _ = tree.admits($0) } }, 0)
    }

    /// A first sighting whose parent nobody has seen: a walk of 4 live parents up to the root.
    func testCheckAFirstSightingWithAWalk() throws {
        let table = FakeProcessTable()
        let events = (0..<Int32(count)).map { index -> UnsafePointer<es_message_t> in
            let first = 1_000 + index * 5
            for step: Int32 in 0..<4 { table.processes[first + step] = (step == 0 ? root.pid : first + step - 1, late) }
            return message(ES_EVENT_TYPE_NOTIFY_OPEN, by: TreeProcess(pid: first + 4, started: late,
                                                                     parent: first + 3)).raw
        }
        try benchmark("capture.tree.check.walk", operations: count, setUp: { table.tree(roots: [root]) }) { tree in
            guard events.allSatisfy(tree.admits) else { throw BenchmarkFailure("A walk missed the root") }
        }
    }

    /// The lineage client's fork of a member's child, then its exit, with the exits pruned as they linger out.
    func testNoteForksAndExits() throws {
        let children = (0..<Int32(count)).map { TreeProcess(pid: 1_000 + $0, started: late, parent: root.pid) }
        let forks = children.map { forkMessage(of: $0, by: root).raw }
        let exits = children.map { message(ES_EVENT_TYPE_NOTIFY_EXIT, by: $0).raw }
        try benchmark("lineage.tree.note", unit: "message", operations: count * 2,
                      setUp: { [FakeProcessTable().tree(roots: [root])] }) { trees in
            for index in 0..<count {
                let now = Double(index) / 50
                ProcessTree.note(forks[index], to: trees, at: now)
                ProcessTree.note(exits[index], to: trees, at: now)
            }
        }
    }
}
