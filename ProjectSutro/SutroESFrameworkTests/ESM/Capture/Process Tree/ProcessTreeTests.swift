//
//  ProcessTreeTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
import EndpointSecurity
@testable import SutroESFramework


// MARK: - Process tree membership
/// Pins how a capture lane decides whether an event's process is in a stream's tree: from the event's own parents,
/// by walking live parents once, by a program's new launch, and what pid reuse and exits change.
final class ProcessTreeTests: XCTestCase {
    /// A process started after the stream began.
    private let late: UInt64 = 2_000_000_000
    /// The root, `--tree 100`, started before the stream.
    private let root = TreeProcess(pid: 100, started: 500, path: "/bin/zsh")
    /// The system's processes.
    private var table = FakeProcessTable()

    /// A root's child is in by its parent token, before the tracker hears of it and with nothing read.
    func testAChildOfARootIsInBeforeTheTrackerHearsOfIt() {
        let tree = table.tree(roots: [root])
        XCTAssertTrue(admits(tree, root))
        XCTAssertTrue(admits(tree, TreeProcess(pid: 200, started: late, parent: 100)))
        XCTAssertFalse(admits(tree, TreeProcess(pid: 300, started: late, parent: 1)))
        XCTAssertEqual(table.reads, 0)
    }

    /// A grandchild whose ancestors nobody has seen is found by walking live parents, ten deep. The walk keeps every
    /// ancestor, so a cousin's first event reads nothing.
    func testAGrandchildIsFoundByWalkingLiveParents() {
        let tree = table.tree(roots: [root])
        for pid: Int32 in 101...110 { table.processes[pid] = (pid - 1, late + UInt64(pid)) }
        XCTAssertTrue(admits(tree, TreeProcess(pid: 111, started: late, parent: 110)))
        XCTAssertEqual(table.reads, 10)
        XCTAssertTrue(admits(tree, TreeProcess(pid: 112, started: late, parent: 105)))
        XCTAssertEqual(table.reads, 10)
    }

    /// An outsider is judged once. The tracker's forks then add a child daemonized by a double fork, whose first
    /// event came before the tracker heard of either fork.
    func testAnOutsiderIsJudgedOnceAndTheTrackersForkNoteAddsIt() {
        let tree = table.tree(roots: [root])
        let daemon = TreeProcess(pid: 202, started: late + 2, parent: 1, originalPPID: 201)
        XCTAssertFalse(admits(tree, daemon))
        XCTAssertFalse(admits(tree, daemon))
        XCTAssertEqual(table.reads, 0)

        let middle = TreeProcess(pid: 201, started: late + 1, parent: 100)
        ProcessTree.note(forkMessage(of: middle, by: root).raw, to: [tree], at: 0)
        ProcessTree.note(forkMessage(of: TreeProcess(pid: 202, started: late + 2, parent: 201), by: middle).raw,
                         to: [tree], at: 0)
        XCTAssertTrue(admits(tree, daemon))
    }

    /// A member's exec keeps its pid and start time, so the new image is in with no tracker.
    func testAMembersExecStaysInTheTree() {
        let tree = table.tree(roots: [root])
        let shell = TreeProcess(pid: 200, started: late, parent: 100)
        var listing = shell
        (listing.path, listing.pidversion) = ("/bin/ls", 2)
        XCTAssertTrue(admits(tree, shell))
        XCTAssertTrue(tree.admits(execMessage(of: listing, by: shell).raw))
        XCTAssertTrue(admits(tree, listing))
    }

    /// A reused pid is another process, judged afresh, even when the tracker heard the old one's exit before a
    /// lane judged it.
    func testAReusedPidIsJudgedAfresh() {
        let tree = table.tree(roots: [root])
        let child = TreeProcess(pid: 200, started: late, parent: 100)
        ProcessTree.note(message(ES_EVENT_TYPE_NOTIFY_EXIT, by: child).raw, to: [tree], at: 0)
        XCTAssertTrue(admits(tree, child))
        XCTAssertFalse(admits(tree, TreeProcess(pid: 200, started: late + 1, parent: 1)))
    }

    /// An XPC service's child is in by its responsible process when its first event comes before the service's.
    /// A fork tree follows the Unix parent alone, and the service's parent is launchd.
    func testAnXPCServicesChildIsInByItsResponsibleProcessButNotWithForkTree() {
        let child = TreeProcess(pid: 301, started: late + 1, parent: 300, responsible: 100)
        table.processes[300] = (1, late)
        XCTAssertTrue(admits(table.tree(roots: [root]), child))
        XCTAssertEqual(table.reads, 0)
        XCTAssertFalse(admits(table.tree(roots: [root], parentage: .fork), child))
        XCTAssertEqual(table.reads, 1)
    }

    /// A child launchd adopted follows the parent it was forked by, in both chains.
    func testAnAdoptedChildFollowsItsOriginalParentInBothChains() {
        for parentage in [ProcessTree.Parentage.launchedByParent, .fork] {
            let tree = table.tree(roots: [root], parentage: parentage)
            XCTAssertTrue(admits(tree, TreeProcess(pid: 200, started: late, parent: 100)))
            XCTAssertTrue(admits(tree, TreeProcess(pid: 201, started: late, parent: 1, originalPPID: 200)),
                          "\(parentage)")
        }
    }

    /// A member that exits stays in the tree for its children's late events, then is forgotten.
    func testAnExitedMemberLingersThenIsForgotten() {
        let tree = table.tree(roots: [root])
        let child = TreeProcess(pid: 200, started: late, parent: 100)
        XCTAssertTrue(admits(tree, child))
        ProcessTree.note(message(ES_EVENT_TYPE_NOTIFY_EXIT, by: child).raw, to: [tree], at: 50)
        ProcessTree.note(message(ES_EVENT_TYPE_NOTIFY_OPEN, by: root).raw, to: [tree],
                         at: 50 + ProcessLineage.lingers - 0.001)
        XCTAssertTrue(admits(tree, TreeProcess(pid: 201, started: late, parent: 200)))
        ProcessTree.note(message(ES_EVENT_TYPE_NOTIFY_OPEN, by: root).raw, to: [tree], at: 50 + ProcessLineage.lingers)
        XCTAssertFalse(admits(tree, TreeProcess(pid: 202, started: late, parent: 200)))
    }

    /// `--tree-process` starts a tree at each new launch of a program: a first sighting started after the stream
    /// began, or an exec of it or of a script by that name. A copy running before is out, and so are the old image's
    /// events that arrive after an exec made it a root.
    func testTreeProcessStartsATreeAtEachNewLaunchOnly() {
        let tree = table.tree(roots: [], programs: ["zsh", "/opt/tool/bin/run", "deploy.sh"])
        XCTAssertTrue(admits(tree, TreeProcess(pid: 200, started: late, path: "/bin/zsh")))
        XCTAssertTrue(admits(tree, TreeProcess(pid: 201, started: late, parent: 200)), "Its child")
        XCTAssertFalse(admits(tree, TreeProcess(pid: 202, started: 500, path: "/bin/zsh")), "Running before")
        XCTAssertFalse(admits(tree, TreeProcess(pid: 203, started: late, path: "/bin/zshx")))
        XCTAssertFalse(admits(tree, TreeProcess(pid: 204, started: late, path: "/opt/tool/bin/runner")))

        let shell = TreeProcess(pid: 300, started: 500, path: "/bin/bash")
        var tool = shell
        (tool.path, tool.pidversion) = ("/opt/tool/bin/run", 2)
        XCTAssertFalse(admits(tree, shell, machTime: 10))
        XCTAssertTrue(tree.admits(execMessage(of: tool, by: shell, machTime: 50).raw))
        XCTAssertFalse(admits(tree, shell, machTime: 40), "The old image's event, late")
        XCTAssertTrue(admits(tree, tool, machTime: 60))

        let script = TreeProcess(pid: 400, started: 500, path: "/bin/bash")
        var interpreter = script
        (interpreter.path, interpreter.pidversion) = ("/bin/sh", 2)
        XCTAssertTrue(tree.admits(execMessage(of: interpreter, by: script, script: "/Users/me/deploy.sh").raw))
        let other = TreeProcess(pid: 401, started: 500, path: "/bin/bash")
        var otherInterpreter = other
        (otherInterpreter.path, otherInterpreter.pidversion) = ("/bin/sh", 2)
        XCTAssertFalse(tree.admits(execMessage(of: otherInterpreter, by: other, script: "/Users/me/deploy.sh.bak").raw))
    }

    /// A flow is kept by its process's pid while the process is a member, live or lingering, and an unknown pid is
    /// walked while it's alive.
    func testAFlowIsKeptByItsPidDuringTheLinger() {
        let tree = table.tree(roots: [root])
        let child = TreeProcess(pid: 200, started: late, parent: 100)
        XCTAssertTrue(admits(tree, child))
        XCTAssertTrue(tree.admits(flowPID: 200))
        table.processes[201] = (200, late)
        table.processes[300] = (1, late)
        XCTAssertTrue(tree.admits(flowPID: 201), "Walked")
        XCTAssertFalse(tree.admits(flowPID: 300))
        XCTAssertFalse(tree.admits(flowPID: 999), "Gone, and never seen")

        ProcessTree.note(message(ES_EVENT_TYPE_NOTIFY_EXIT, by: child).raw, to: [tree], at: 0)
        XCTAssertTrue(tree.admits(flowPID: 200), "Lingering")
    }

    /// An `original_ppid` or responsible pid names the process that had the pid then. A member that reused the pid
    /// started after the process, so it vouches for nothing. A process started after the member is in.
    func testAMemberThatReusedAnOldParentsPidVouchesForNothing() {
        let tree = table.tree(roots: [root])
        XCTAssertTrue(admits(tree, TreeProcess(pid: 200, started: late + 20, parent: 100)))
        XCTAssertFalse(admits(tree, TreeProcess(pid: 300, started: late + 10, parent: 1, originalPPID: 200)))
        XCTAssertFalse(admits(tree, TreeProcess(pid: 301, started: late + 10, parent: 1, responsible: 200)))
        XCTAssertTrue(admits(tree, TreeProcess(pid: 302, started: late + 30, parent: 1, originalPPID: 200)))
        XCTAssertTrue(admits(tree, TreeProcess(pid: 303, started: late + 30, parent: 1, responsible: 200)))
    }

    /// A flow's verdict doesn't stop a lane judging the process by its own fields. A running XPC service of the
    /// root whose flow comes first is in from its first event, and so are its later flows. An outsider's flow is
    /// judged once.
    func testAFlowsVerdictLetsALaneJudgeTheProcess() {
        let tree = table.tree(roots: [root])
        table.processes[300] = (1, late)
        XCTAssertFalse(tree.admits(flowPID: 300))
        XCTAssertFalse(tree.admits(flowPID: 300))
        XCTAssertEqual(table.reads, 1)
        XCTAssertTrue(admits(tree, TreeProcess(pid: 300, started: late, parent: 1, responsible: 100)))
        XCTAssertTrue(tree.admits(flowPID: 300))
    }

    /// A walk that can't decide, past ``ProcessTree/walkLimit`` reads or at a process gone partway, leaves the process
    /// out for good, so its later events read nothing, and remembers none of the processes it walked.
    func testAWalkThatCantDecideRemembersOnlyItsProcess() {
        let tree = table.tree(roots: [root])
        for pid: Int32 in 101...140 { table.processes[pid] = (pid - 1, late + UInt64(pid)) }
        let deepest = TreeProcess(pid: 141, started: late + 141, parent: 140)
        XCTAssertFalse(admits(tree, deepest), "41 deep")
        XCTAssertEqual(tree.state.withLock { Set($0.entries.keys) }, [100, 141], "No process walked is remembered")
        let reads = table.reads
        XCTAssertFalse(admits(tree, deepest))
        XCTAssertEqual(table.reads, reads, "Its second event reads nothing")
        XCTAssertTrue(admits(tree, TreeProcess(pid: 120, started: late + 120, parent: 119)), "20 below the root")
        XCTAssertFalse(admits(tree, deepest), "It stays out")

        let flowReads = table.reads
        XCTAssertFalse(tree.admits(flowPID: 141))
        XCTAssertFalse(tree.admits(flowPID: 141))
        XCTAssertEqual(table.reads, flowReads, "A flow of a process already judged reads nothing")
        table.processes[160] = (250, late + 160)
        XCTAssertFalse(tree.admits(flowPID: 160), "Its parent 250 is gone, so its walk can't decide")
        let walkedOnce = table.reads
        XCTAssertFalse(tree.admits(flowPID: 160))
        XCTAssertEqual(table.reads, walkedOnce, "Its next flow isn't walked again")
        XCTAssertTrue(admits(tree, TreeProcess(pid: 160, started: late + 160, parent: 250, responsible: 100)),
                      "A lane still judges it by its responsible process")

        table.processes[201] = (200, late)
        let orphan = TreeProcess(pid: 202, started: late, parent: 201)
        XCTAssertFalse(admits(tree, orphan), "200 is gone")
        table.processes[200] = (100, late)
        XCTAssertTrue(admits(tree, TreeProcess(pid: 201, started: late, parent: 200)))
    }

    /// A program's new image seen before its exec joins from that event on, so the old image's late events stay out.
    /// The exec moves the join back to the exec.
    func testAProgramSeenBeforeItsExecLeavesTheOldImageOut() {
        let tree = table.tree(roots: [], programs: ["run"])
        let shell = TreeProcess(pid: 300, started: late, path: "/bin/bash")
        var tool = shell
        (tool.path, tool.pidversion) = ("/opt/tool/bin/run", 2)
        XCTAssertTrue(admits(tree, tool, machTime: 60))
        XCTAssertFalse(admits(tree, shell, machTime: 40), "The old image's event, late")
        XCTAssertTrue(tree.admits(execMessage(of: tool, by: shell, machTime: 50).raw))
        XCTAssertTrue(admits(tree, tool, machTime: 55))
        XCTAssertFalse(admits(tree, shell, machTime: 40))
        XCTAssertFalse(admits(tree, TreeProcess(pid: 301, started: late + 1, parent: 300), machTime: 45),
                       "A child's event from before the exec")
    }

    /// The live reader gives a running process's parent and start time.
    func testTheLiveReaderReadsAParentAndStartTime() throws {
        let read = try XCTUnwrap(ProcessTree.Reads.live.bsd(getpid()))
        XCTAssertEqual(read.parent, getppid())
        XCTAssertLessThan(read.started, UInt64(Date().timeIntervalSince1970 * 1_000_000))
        XCTAssertGreaterThan(read.started, 0)
    }
}
