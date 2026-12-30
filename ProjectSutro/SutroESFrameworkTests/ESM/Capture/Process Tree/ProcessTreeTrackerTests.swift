//
//  ProcessTreeTrackerTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
import EndpointSecurity
@testable import SutroESFramework


// MARK: - The tree's tracker
/// Pins what the lineage client's forks, execs and exits add to a stream's tree: an app a member opened, from Launch
/// Services' launch notice, before or after its exec is heard, and that it never removes a member.
final class ProcessTreeTrackerTests: XCTestCase {
    /// A process started after the stream began.
    private let late: UInt64 = 2_000_000_000
    /// The root, `--tree 100`.
    private let root = TreeProcess(pid: 100, started: 500, path: "/bin/zsh")
    /// `xpcproxy`, as launchd starts an app's job with it.
    private lazy var xpcproxy = TreeProcess(pid: 500, started: late, path: LaunchedByParent.Lineage.xpcProxyPath)
    /// The app `xpcproxy` execs.
    private lazy var app = TreeProcess(pid: 500, started: late,
                                       path: "/Applications/Example.app/Contents/MacOS/Example", pidversion: 2)
    /// `open -a Example`, run by the root.
    private lazy var open = TreeProcess(pid: 150, started: late, parent: root.pid, path: "/usr/bin/open")
    /// The system's processes.
    private let table = FakeProcessTable()

    /// A lane's yes stands: the tracker's fork and exec of the same process by an outsider add nothing and remove
    /// nothing.
    func testTheTrackerNeverRemovesAMember() {
        let service = TreeProcess(pid: 300, started: late, parent: 1)
        let child = TreeProcess(pid: 301, started: late + 1, parent: 300, responsible: root.pid)
        let tree = table.tree(roots: [root])
        XCTAssertTrue(admits(tree, child))
        var forked = child
        forked.responsible = service.pid
        ProcessTree.note(forkMessage(of: forked, by: service).raw, to: [tree], at: 0)
        forked.pidversion = 2
        ProcessTree.note(execMessage(of: forked, by: child).raw, to: [tree], at: 0)
        XCTAssertTrue(admits(tree, child))
        XCTAssertFalse(admits(tree, service))
    }

    /// Launch Services' launch notice can come before the tracker hears the app's exec. The app's pid stays joinable
    /// for its first event and its exec, until it lingers out. A notice from a launcher outside the tree, or to a
    /// fork tree, joins nothing.
    func testALaunchNoticeJoinsTheAppBeforeItsExecIsHeard() {
        let tree = table.tree(roots: [root]), forkTree = table.tree(roots: [root], parentage: .fork)
        for tree in [tree, forkTree] { tree.note(appLaunch: app.pid, launcher: root.pid, at: 0) }
        XCTAssertTrue(admits(tree, app))
        XCTAssertFalse(admits(forkTree, app))
        ProcessTree.note(execMessage(of: app, by: xpcproxy).raw, to: [tree], at: 1)
        XCTAssertTrue(admits(tree, app))

        let other = TreeProcess(pid: 600, started: late), expired = TreeProcess(pid: 700, started: late)
        tree.note(appLaunch: other.pid, launcher: 300, at: 1)
        tree.note(appLaunch: expired.pid, launcher: root.pid, at: 1)
        tree.note(appLaunch: 800, launcher: root.pid, at: 1 + ProcessLineage.lingers)
        XCTAssertFalse(admits(tree, other))
        XCTAssertFalse(admits(tree, expired), "Its pid was joinable for a while only")
    }

    /// The notice can come before the tracker hears of its launcher, which hears `open`'s fork late. The app joins
    /// once the launcher does: at the app's first event, or when the tracker writes the launcher in after a lane
    /// judged the app out.
    func testALaunchNoticeBeforeItsLauncherIsKnownJoinsTheAppOnceItIs() {
        let tree = table.tree(roots: [root]), judgedFirst = table.tree(roots: [root])
        for tree in [tree, judgedFirst] { tree.note(appLaunch: app.pid, launcher: open.pid, at: 0) }
        XCTAssertFalse(admits(judgedFirst, app))
        ProcessTree.note(forkMessage(of: open, by: root).raw, to: [tree, judgedFirst], at: 0.24)
        XCTAssertTrue(admits(tree, app))
        XCTAssertTrue(admits(judgedFirst, app))
    }

    /// The notice can come after the tracker heard the app's exec, after a lane judged the app out, and after `open`
    /// exited.
    func testALaunchNoticeJoinsTheAppAfterItsExecIsHeard() {
        let tree = table.tree(roots: [root])
        XCTAssertTrue(admits(tree, open))
        ProcessTree.note(execMessage(of: app, by: xpcproxy).raw, to: [tree], at: 0)
        XCTAssertFalse(admits(tree, app))
        ProcessTree.note(message(ES_EVENT_TYPE_NOTIFY_EXIT, by: open).raw, to: [tree], at: 1)
        tree.note(appLaunch: app.pid, launcher: open.pid, at: 2)
        XCTAssertTrue(admits(tree, app))
    }
}
