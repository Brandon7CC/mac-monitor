//
//  LaunchServicesLaunchNoticesTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
import EndpointSecurity
@testable import SutroESFramework


// MARK: - Launch Services' launch notices
/// Pins how the lineage monitor hears Launch Services' launch notices: while a capture session holds it or a watched
/// tree follows Launched by parent, and what a notice adds to the table and to the trees: an app a lingering `open`
/// launched.
final class LaunchServicesLaunchNoticesTests: XCTestCase {
    /// A process started after the stream began.
    private let late: UInt64 = 2_000_000_000
    /// The root, `--tree 100`.
    private let root = TreeProcess(pid: 100, started: 500, path: "/bin/zsh")
    /// `open -a Example`, run by the root.
    private lazy var open = TreeProcess(pid: 150, started: late, parent: root.pid, path: "/usr/bin/open")
    /// The notices the monitor hears.
    private let notices = FakeLaunchNotices()
    /// Makes the lineage client.
    private let clients = FakeEndpointSecurityClientFactory()
    /// The monitor's clock, in seconds.
    private var now: TimeInterval = 0
    /// The system's processes.
    private let table = FakeProcessTable()
    private lazy var monitor = LineageMonitor(lineage: ProcessLineage(), factory: clients,
                                              clock: { [unowned self] in now }, running: { [] },
                                              arguments: { _ in [] }, notices: notices)

    /// Start the lineage client.
    override func setUp() {
        super.setUp()
        XCTAssertNil(monitor.acquire())
    }

    /// Stop the lineage client.
    override func tearDown() {
        monitor.release()
        super.tearDown()
    }

    /// An app Launch Services starts through `xpcproxy`.
    ///
    /// - Parameter pid: Its pid.
    /// - Returns: `xpcproxy` and the app it execs.
    private func app(_ pid: pid_t) -> (proxy: TreeProcess, app: TreeProcess) {
        (TreeProcess(pid: pid, started: late, path: LaunchedByParent.Lineage.xpcProxyPath),
         TreeProcess(pid: pid, started: late, path: "/Applications/Example.app/Contents/MacOS/Example",
                     pidversion: 2))
    }

    /// Watch a tree, and wait until the notices are started or stopped for it.
    ///
    /// - Parameter tree: The tree.
    private func watch(_ tree: ProcessTree) {
        monitor.watch(tree)
        monitor.waitForLaunchNotices()
    }

    /// Stop watching a tree, and wait until the notices are started or stopped for it.
    ///
    /// - Parameter tree: The tree.
    private func unwatch(_ tree: ProcessTree) {
        monitor.unwatch(tree)
        monitor.waitForLaunchNotices()
    }

    /// Have the lineage client hear a message.
    ///
    /// - Parameter fixture: The message.
    private func hear(_ fixture: RawMessageFixture) {
        clients.clients[0].deliver(fixture)
    }

    /// The root runs `open`, which exits and lingers.
    private func rootRunsOpen() {
        hear(forkMessage(of: open, by: root))
        hear(message(ES_EVENT_TYPE_NOTIFY_EXIT, by: open))
    }

    /// The notices run while a capture session holds the monitor, with no tree at all.
    func testTheNoticesRunWhileACaptureSessionHoldsTheMonitor() {
        monitor.waitForLaunchNotices()
        XCTAssertEqual([notices.starts, notices.stops], [1, 0])
        XCTAssertNil(monitor.acquire())
        monitor.release()
        monitor.waitForLaunchNotices()
        XCTAssertEqual([notices.starts, notices.stops], [1, 0], "One session still captures")
        monitor.release()
        monitor.waitForLaunchNotices()
        XCTAssertEqual([notices.starts, notices.stops], [1, 1])
        XCTAssertNil(monitor.acquire())
    }

    /// A capture session whose lineage client Endpoint Security refused hears no notices: nothing reads the table.
    func testNoNoticesRunWithoutALineageClient() {
        let unheard = FakeLaunchNotices()
        let refused = LineageMonitor(lineage: ProcessLineage(),
                                     factory: FakeEndpointSecurityClientFactory(refusals: [0: .tooManyClients]),
                                     running: { [] }, notices: unheard)
        XCTAssertEqual(refused.acquire(), .tooManyClients)
        refused.waitForLaunchNotices()
        XCTAssertEqual([unheard.starts, unheard.stops], [0, 0])
        XCTAssertNil(refused.acquire(), "The next session's client is made")
        refused.waitForLaunchNotices()
        XCTAssertEqual([unheard.starts, unheard.stops], [1, 0])
        refused.release()
        refused.release()
        refused.waitForLaunchNotices()
        XCTAssertEqual([unheard.starts, unheard.stops], [1, 1])
    }

    /// A notice reaches the lineage table, by the app's `LSASN`.
    func testANoticeReachesTheTable() {
        monitor.waitForLaunchNotices()
        notices.deliver(LaunchNotice(app: 500, launcher: 150, asn: 7))
        XCTAssertEqual(monitor.lineage.launcher(ofLaunch: 7), 150)
    }

    /// Without a capture session, the notices run while at least one watched tree follows Launched by parent, and
    /// never for fork trees.
    func testTheNoticesRunWhileATreeFollowsLaunchedByParent() {
        monitor.release()
        defer { XCTAssertNil(monitor.acquire()) }
        monitor.waitForLaunchNotices()
        let (started, stopped) = (notices.starts, notices.stops)
        let fork = table.tree(roots: [root], parentage: .fork)
        let first = table.tree(roots: [root]), second = table.tree(roots: [root])
        watch(fork)
        XCTAssertEqual(notices.starts, started, "A fork tree needs no notices")
        watch(first)
        watch(second)
        XCTAssertEqual(notices.starts, started + 1)
        unwatch(first)
        XCTAssertEqual(notices.stops, stopped)
        unwatch(second)
        XCTAssertEqual(notices.stops, stopped + 1)
        XCTAssertFalse(notices.isListening)
        unwatch(fork)
        watch(fork)
        XCTAssertEqual([notices.starts, notices.stops], [started + 1, stopped + 1])
    }

    /// An app a lingering `open` launched joins from the notice, before the lineage client hears the app's exec.
    func testANoticeJoinsAnAppALingeringOpenLaunched() {
        let tree = table.tree(roots: [root]), launched = app(500)
        watch(tree)
        rootRunsOpen()
        now = 1
        notices.deliver(LaunchNotice(app: launched.app.pid, launcher: open.pid))
        XCTAssertTrue(admits(tree, launched.app), "Before its exec is heard")
        hear(execMessage(of: launched.app, by: launched.proxy))
        XCTAssertTrue(admits(tree, launched.app))
        unwatch(tree)
    }

    /// Launch Services is called outside the monitor's lock, so a slow start doesn't hold up a capture session's
    /// acquire and release.
    func testASlowStartDoesNotHoldUpCaptureSessions() {
        let slow = FakeLaunchNotices(), gate = DispatchSemaphore(value: 0)
        let entered = expectation(description: "Started"), acquired = expectation(description: "Acquired")
        slow.onStart = {
            entered.fulfill()
            gate.wait()
        }
        let monitor = LineageMonitor(lineage: ProcessLineage(), factory: FakeEndpointSecurityClientFactory(),
                                     running: { [] }, arguments: { _ in [] }, notices: slow)
        let tree = table.tree(roots: [root])
        DispatchQueue.global().async { monitor.watch(tree) }
        wait(for: [entered], timeout: 5)
        DispatchQueue.global().async {
            monitor.acquire()
            monitor.release()
            acquired.fulfill()
        }
        wait(for: [acquired], timeout: 1)
        gate.signal()
        monitor.unwatch(tree)
        monitor.waitForLaunchNotices()
        XCTAssertEqual([slow.starts, slow.stops], [1, 1])
    }

    /// Launch Services' real notices start and stop on this Mac.
    func testTheLiveNoticesStartAndStop() {
        let live = LaunchServicesLaunchNotices()
        XCTAssertTrue(live.start { _ in })
        XCTAssertFalse(live.start { _ in }, "It's started already")
        live.stop()
        live.stop()
        XCTAssertTrue(live.start { _ in }, "It starts again")
        live.stop()
    }
}


// MARK: - A scripted notice source
/// Launch Services' launch notices, scripted: a test delivers each one on its own thread.
private final class FakeLaunchNotices: LaunchNoticeSource {
    /// How many times it was started.
    private(set) var starts = 0
    /// How many times it was stopped.
    private(set) var stops = 0
    /// Where notices go while it runs.
    private var handler: ((LaunchNotice) -> Void)?
    /// Called at each start, before it starts.
    var onStart: (() -> Void)?

    /// Is it running?
    var isListening: Bool { handler != nil }

    /// - Parameter handler: Called with each notice.
    /// - Returns: `true`.
    func start(_ handler: @escaping (LaunchNotice) -> Void) -> Bool {
        onStart?()
        starts += 1
        self.handler = handler
        return true
    }

    /// Stop delivering notices.
    func stop() {
        stops += 1
        handler = nil
    }

    /// Deliver a notice, when it runs.
    ///
    /// - Parameter notice: The notice.
    func deliver(_ notice: LaunchNotice) {
        handler?(notice)
    }
}
