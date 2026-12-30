//
//  ProcessTreeLaunchTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/15/26.
//

import XCTest
import EndpointSecurity
@testable import SutroESFramework


// MARK: - New launches
/// Pins when `--tree-process` starts a tree: a program's new launch, told apart from the forks of a copy that ran
/// before the stream, and what each lane sees when it judges a process before the lineage client hears of it.
final class ProcessTreeLaunchTests: XCTestCase {
    /// A process started after the stream began.
    private let late: UInt64 = 2_000_000_000
    /// The system's processes.
    private var table = FakeProcessTable()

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

    /// A copy that ran before the stream forks for each command it runs, and the fork runs its image until it execs.
    /// It's not a new launch, so the command stays out. A new copy it launches is one, from its exec.
    func testAForkOfACopyRunningBeforeTheStreamIsNotANewLaunch() {
        let tree = table.tree(roots: [], programs: ["zsh"])
        table.processes[250] = (1, 400)
        table.paths[300] = "/bin/zsh"
        let oldShell = TreeProcess(pid: 300, started: 500, parent: 250, path: "/bin/zsh")
        let copy = TreeProcess(pid: 301, started: late, parent: 300, path: "/bin/zsh")
        XCTAssertFalse(tree.admits(forkMessage(of: copy, by: oldShell).raw))
        var listing = copy
        (listing.path, listing.pidversion) = ("/bin/ls", 2)
        XCTAssertFalse(tree.admits(execMessage(of: listing, by: copy, machTime: 20).raw),
                       "A command the old shell runs")
        XCTAssertFalse(admits(tree, listing, machTime: 30))

        let copy2 = TreeProcess(pid: 302, started: late + 1, parent: 300, path: "/bin/zsh")
        var relaunch = copy2
        relaunch.pidversion = 2
        XCTAssertTrue(tree.admits(execMessage(of: relaunch, by: copy2, machTime: 40).raw), "A new zsh it launches")
        XCTAssertTrue(admits(tree, relaunch, machTime: 50))
        XCTAssertTrue(admits(tree, TreeProcess(pid: 303, started: late + 2, parent: 302, path: "/bin/zsh",
                                               pidversion: 3, parentPidversion: 2), machTime: 60),
                      "A fork of the new zsh")
    }

    /// Each lane is its own client, so a lane can see a new copy an old shell launches before the lineage client
    /// hears its exec. Its image came from an exec, so it's in from that first event, and its exec moves the join
    /// back. So is a new copy of another program in the set. The old shell's fork stays out, judged before it execs
    /// a command or after.
    func testANewCopyAnOldShellLaunchesIsInBeforeItsExecIsHeard() {
        let tree = table.tree(roots: [], programs: ["zsh", "bash"])
        table.processes[250] = (1, 400)
        table.paths[300] = "/bin/zsh"
        let relaunch = TreeProcess(pid: 302, started: late + 1, parent: 300, path: "/bin/zsh", pidversion: 2)
        table.execs[302] = 2
        XCTAssertTrue(admits(tree, relaunch, machTime: 41), "Its first file event, before its exec is heard")
        XCTAssertTrue(admits(tree, relaunch, machTime: 42))
        let forked = TreeProcess(pid: 302, started: late + 1, parent: 300, path: "/bin/zsh")
        ProcessTree.note(execMessage(of: relaunch, by: forked, machTime: 40).raw, to: [tree], at: 0)
        XCTAssertTrue(admits(tree, relaunch, machTime: 40), "Its exec moves the join back")

        let bash = TreeProcess(pid: 304, started: late + 3, parent: 300, path: "/bin/bash", pidversion: 2)
        table.execs[304] = 2
        XCTAssertTrue(admits(tree, bash, machTime: 41), "A new bash it launches")

        XCTAssertFalse(admits(tree, TreeProcess(pid: 301, started: late, parent: 300, path: "/bin/zsh"),
                              machTime: 30), "An old shell's fork, before it execs")
        table.execs[303] = 2
        XCTAssertFalse(admits(tree, TreeProcess(pid: 303, started: late + 2, parent: 300, path: "/bin/zsh"),
                              machTime: 30), "An old shell's fork, judged after it exec'd ls")
    }

    /// A lane can judge a new copy's fork image first, before it execs, and that image is out. Its exec'd image is
    /// judged again at its first event, and the earlier image the tree judged says it came from an exec, with nothing
    /// live read. So a copy that exec'd its last command in place first, as `zsh -c` does, is in, and so is the
    /// command. The old shell's own commands stay out.
    func testANewCopyWhoseForkImageALaneJudgedFirstIsInFromItsExecdImage() {
        let tree = table.tree(roots: [], programs: ["zsh"])
        table.processes[250] = (1, 400)
        table.processes[300] = (250, 500)
        table.paths[300] = "/bin/zsh"
        let forked = TreeProcess(pid: 302, started: late + 1, parent: 300, path: "/bin/zsh")
        var relaunch = forked, command = forked
        relaunch.pidversion = 2
        (command.path, command.pidversion) = ("/bin/cat", 3)
        table.execs[302] = 3
        XCTAssertFalse(admits(tree, forked, machTime: 35), "It opens a redirect's target before it execs")
        XCTAssertTrue(admits(tree, relaunch, machTime: 41), "It opens /etc/zshenv, judged after it exec'd cat")
        XCTAssertTrue(admits(tree, command, machTime: 43), "cat opens /etc/hosts")
        XCTAssertFalse(admits(tree, forked, machTime: 36), "The fork image's late event")

        let fork = TreeProcess(pid: 301, started: late, parent: 300, path: "/bin/zsh")
        var listing = fork
        (listing.path, listing.pidversion) = ("/bin/ls", 2)
        XCTAssertFalse(admits(tree, fork, machTime: 30), "An old shell's fork")
        XCTAssertFalse(admits(tree, listing, machTime: 31), "The ls it execs, judged again")
    }

    /// A new copy first judged after it exec'd again names an image that's gone, as an old shell's fork judged after
    /// it exec'd a command does. It's out until its exec is heard, then in from the exec.
    func testANewCopyFirstJudgedAfterItExecdAgainIsInOnceItsExecIsHeard() {
        let tree = table.tree(roots: [], programs: ["zsh"])
        table.processes[250] = (1, 400)
        table.processes[300] = (250, 500)
        table.paths[300] = "/bin/zsh"
        let forked = TreeProcess(pid: 302, started: late + 1, parent: 300, path: "/bin/zsh")
        var relaunch = forked, command = forked
        relaunch.pidversion = 2
        (command.path, command.pidversion) = ("/bin/cat", 3)
        table.execs[302] = 3
        XCTAssertFalse(admits(tree, relaunch, machTime: 41), "Judged after it exec'd cat")
        XCTAssertFalse(admits(tree, command, machTime: 43))
        ProcessTree.note(execMessage(of: relaunch, by: forked, machTime: 40).raw, to: [tree], at: 0)
        XCTAssertTrue(admits(tree, command, machTime: 43))
        XCTAssertTrue(admits(tree, relaunch, machTime: 41))
    }

    /// A subshell of a new copy runs the copy's image, and the copy may not be known yet. The copy started after the
    /// stream began and its image came from an exec, so the subshell is in for its whole life, from whichever event a
    /// lane judges first. A subshell of an old shell's fork stays out.
    func testASubshellOfANewCopyIsInBeforeTheCopyIsKnown() {
        let tree = table.tree(roots: [], programs: ["zsh"])
        table.processes[250] = (1, 400)
        table.processes[300] = (250, 500)
        table.processes[301] = (300, late)
        table.processes[302] = (300, late + 1)
        for pid: Int32 in [300, 301, 302] { table.paths[pid] = "/bin/zsh" }
        table.execs[302] = 2
        let subshell = TreeProcess(pid: 303, started: late + 2, parent: 302, path: "/bin/zsh", pidversion: 3,
                                   parentPidversion: 2)
        XCTAssertTrue(admits(tree, subshell, machTime: 45), "A subshell of the new zsh")
        XCTAssertTrue(admits(tree, subshell, machTime: 44), "Its earlier event, from a lane that's behind")
        XCTAssertFalse(admits(tree, TreeProcess(pid: 304, started: late + 3, parent: 301, path: "/bin/zsh"),
                              machTime: 46), "A subshell of the old shell's fork")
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

    /// A job an old shell's subshell starts, as `(sleep 100 &)` does, runs the old shell's image until it execs. A
    /// lane may judge it after the subshell exited, after launchd adopted it, or after the subshell exec'd its last
    /// command, ls or a new zsh. Its parent's program can't be read then, so it's not a new launch, and it stays out
    /// with what it runs.
    func testAJobOfAnOldShellsSubshellStaysOut() {
        let tree = table.tree(roots: [], programs: ["zsh"])
        table.processes[250] = (1, 400)
        table.processes[300] = (250, 500)
        table.paths[300] = "/bin/zsh"
        let jobs: [(job: TreeProcess, subshellRuns: String?, label: String)] = [
            (TreeProcess(pid: 302, started: late + 1, parent: 301, path: "/bin/zsh", pidversion: 7,
                         parentPidversion: 6), nil, "Its subshell exited"),
            (TreeProcess(pid: 304, started: late + 1, parent: 1, originalPPID: 303, path: "/bin/zsh", pidversion: 7),
             nil, "launchd adopted it"),
            (TreeProcess(pid: 306, started: late + 1, parent: 305, path: "/bin/zsh", pidversion: 7,
                         parentPidversion: 8), "/bin/ls", "Its subshell exec'd ls"),
            (TreeProcess(pid: 308, started: late + 1, parent: 307, path: "/bin/zsh", pidversion: 7,
                         parentPidversion: 8), "/bin/zsh", "Its subshell exec'd a new zsh"),
        ]
        for (job, subshellRuns, label) in jobs {
            if let subshellRuns {
                table.processes[job.parent] = (300, late)
                (table.paths[job.parent], table.execs[job.parent]) = (subshellRuns, 8)
            }
            var sleep = job
            (sleep.path, sleep.pidversion) = ("/bin/sleep", 9)
            XCTAssertFalse(admits(tree, job, machTime: 20), "\(label): the job")
            XCTAssertFalse(tree.admits(execMessage(of: sleep, by: job, machTime: 21).raw), "\(label): its exec")
            XCTAssertFalse(admits(tree, sleep, machTime: 30), "\(label): what it runs")
        }
    }

    /// A shell another program launches, as an app's `zsh -c 'git status'`, is a new launch whose parent is known not
    /// to run zsh. So it's in even when a lane first judges its zsh image after it exec'd git.
    func testAShellAnotherProgramLaunchesIsInJudgedAfterItExecd() {
        let tree = table.tree(roots: [], programs: ["zsh"])
        table.processes[399] = (1, 500)
        table.paths[399] = "/Applications/Editor.app/Contents/MacOS/Editor"
        table.processes[400] = (399, late)
        (table.paths[400], table.execs[400]) = ("/usr/bin/git", 6)
        XCTAssertTrue(admits(tree, TreeProcess(pid: 400, started: late, parent: 399, path: "/bin/zsh", pidversion: 5,
                                               parentPidversion: 2), machTime: 20))
    }
}
