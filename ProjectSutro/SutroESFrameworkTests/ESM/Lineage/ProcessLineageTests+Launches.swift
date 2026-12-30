//
//  ProcessLineageTests+Launches.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/30/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - A launcher that has exited
/// Pins that the launched-by chain keeps the program that launched a process for as long as the process is known:
/// `open` exits and is forgotten long before the app it launched.
extension ProcessLineageTests {
    /// The launched-by chain's paths.
    ///
    /// - Parameter key: The process.
    /// - Returns: Each ancestor's path, nearest first.
    private func launchers(of key: ProcessKey) -> [String] {
        lineage.ancestors(of: key, chain: .launchedBy).map { $0.path ?? $0.key.description }
    }

    /// The app `open` launched.
    private var app: ProcessKey { key(300, 2) }

    /// A shell runs `open`, pid 200, which launches the app, pid 300.
    ///
    /// - Parameter later: Say who launched the app once it's known, as Launch Services' answer does, rather than
    ///   with its exec.
    private func openLaunchesAnApp(later: Bool = false) {
        lineage.seed([(program(100, 1, "/bin/zsh"), 1)])
        lineage.fork(key(200, 1), from: key(100, 1))
        lineage.exec(program(200, 2, "/usr/bin/open"), replacing: key(200, 1), at: 0)
        lineage.exec(program(300, 2, "/Applications/App"), replacing: key(300, 1), parent: key(1, 7),
                     launchedBy: later ? key(1, 7) : key(200, 2), at: 0)
        if later { lineage.setLauncher(key(200, 2), of: app) }
    }

    /// `open` exits, and is forgotten by the time something else is noted.
    private func forgetOpen() {
        lineage.exit(key(200, 2), at: 0)
        lineage.exit(key(999, 1), at: ProcessLineage.lingers + 1)
        XCTAssertNil(lineage.program(key(200, 2)), "Forgotten")
    }

    /// The chain still goes through `open`, however the app's launcher was told.
    func testTheChainKeepsAForgottenLauncher() {
        for later in [false, true] {
            lineage = ProcessLineage()
            openLaunchesAnApp(later: later)
            forgetOpen()
            XCTAssertEqual(launchers(of: app), ["/usr/bin/open", "/bin/zsh"], "Told later: \(later)")
        }
    }

    /// A process that takes `open`'s pid is never the app's launcher.
    func testAReusedPIDIsNeverTheLauncher() {
        openLaunchesAnApp()
        forgetOpen()
        lineage.seed([(program(400, 1, "/bin/bash"), 1)])
        lineage.fork(key(200, 9), from: key(400, 1))
        XCTAssertEqual(launchers(of: app), ["/usr/bin/open", "/bin/zsh"])
    }

    /// A second telling of the app's exec after `open` was forgotten keeps the chain.
    func testASecondTellingKeepsAForgottenLauncher() {
        openLaunchesAnApp()
        forgetOpen()
        lineage.exec(program(300, 2, "/Applications/App"), replacing: key(300, 1), parent: key(1, 7),
                     launchedBy: key(200, 2), at: 0)
        XCTAssertEqual(launchers(of: app), ["/usr/bin/open", "/bin/zsh"])
    }

    /// A child forked between the two tellings of the app's exec has the launcher Launch Services names later.
    func testAChildForkedBetweenTwoTellingsHasTheLauncher() {
        lineage.seed([(program(100, 1, "/bin/zsh"), 1)])
        lineage.fork(key(200, 1), from: key(100, 1))
        lineage.exec(program(200, 2, "/usr/bin/open"), replacing: key(200, 1), at: 0)
        let tellOfTheApp = { [self] in
            lineage.exec(program(300, 2, "/Applications/App"), replacing: key(300, 1), parent: key(1, 7),
                         launchedBy: key(1, 7), at: 0)
        }
        tellOfTheApp()
        lineage.fork(key(301, 1), from: app)
        tellOfTheApp()
        lineage.setLauncher(key(200, 2), of: app)
        XCTAssertEqual(launchers(of: key(301, 1)), ["/Applications/App", "/usr/bin/open", "/bin/zsh"])
    }

    /// A launcher that's replaced, or taken away, is let go.
    func testAReplacedLauncherIsLetGo() {
        openLaunchesAnApp()
        weak var open = lineage.nodes[key(200, 2)]
        forgetOpen()
        lineage.setLauncher(nil, of: app)
        XCTAssertNil(open)
        XCTAssertEqual(launchers(of: app), [])
    }

    /// Programs that name each other as launchers, directly or through a parent, end the chain where it comes round,
    /// and are freed with the table.
    func testLaunchersThatNameEachOtherAreFreed() {
        lineage.seed([(program(100, 1, "/A"), 1), (program(110, 1, "/B"), 1)])
        lineage.setLauncher(key(110, 1), of: key(100, 1))
        lineage.setLauncher(key(100, 1), of: key(110, 1))
        lineage.fork(key(200, 1), from: key(100, 1))
        lineage.setLauncher(key(200, 1), of: key(100, 1))
        XCTAssertEqual(launchers(of: key(110, 1)), ["/A", "/A"], "Then its child, then around")
        weak var first = lineage.nodes[key(100, 1)]
        weak var second = lineage.nodes[key(110, 1)]
        weak var child = lineage.nodes[key(200, 1)]
        lineage.removeAll()
        XCTAssertNil(first)
        XCTAssertNil(second)
        XCTAssertNil(child)
    }

    /// An app that relaunches itself with `open` again and again keeps a bounded number of programs.
    func testARelaunchingAppKeepsABoundedChain() {
        final class Kept {
            weak var node: ProcessLineage.Node?
            init(_ node: ProcessLineage.Node?) { self.node = node }
        }
        var kept: [Kept] = []
        var running = key(1_000, 1)
        lineage.seed([(program(1_000, 1, "/App"), 1)])
        for index in Int32(0)..<1_000 {
            let now = TimeInterval(index) * (ProcessLineage.lingers + 1)
            let open = key(10_000 + index * 2, 1), next = key(10_001 + index * 2, 1)
            lineage.fork(open, from: running)
            lineage.exec(program(open.pid, 2, "/usr/bin/open"), replacing: open, at: now)
            lineage.exec(program(next.pid, 2, "/App"), replacing: next, parent: key(1, 7),
                         launchedBy: key(open.pid, 2), at: now)
            lineage.exit(key(open.pid, 2), at: now)
            lineage.exit(running, at: now)
            running = key(next.pid, 2)
            kept += [Kept(lineage.nodes[key(open.pid, 2)]), Kept(lineage.nodes[running])]
        }
        XCTAssertLessThan(kept.filter { $0.node != nil }.count, 3 * ProcessLineage.walkLimit)
    }
}
