//
//  LaunchedByParentLauncherTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/30/26.
//

import XCTest
import EndpointSecurity
@testable import SutroESFramework


// MARK: - A launcher Launch Services names by its pid
/// Pins how a launcher known by its pid alone, as macOS 13's record names `open`, is named from the programs the
/// lineage table remembers, never from a live lookup.
final class LaunchedByParentLauncherTests: XCTestCase {
    /// The app's pid.
    private let appPID: pid_t = 606
    /// `open`'s pid.
    private let openPID: pid_t = 700
    /// The app, as its exec names it.
    private var app: AuditToken { Self.appToken(appPID) }
    /// `open`, or whatever runs on its pid.
    private var open: AuditToken { Self.appToken(openPID) }

    /// Launch Services' record of the app, naming a launcher it has no record of by a pid-type `LSParentASN`.
    ///
    /// - Parameter pid: The launcher's pid.
    /// - Returns: The record.
    private func record(launcher pid: pid_t) -> LaunchServicesRecord {
        LaunchServicesRecord(token: app, launchedByLaunchServices: true, hasParentASN: true, parentPID: pid)
    }

    /// A table that knows a shell.
    ///
    /// - Returns: The table.
    private func shellTable() -> ProcessLineage {
        let lineage = ProcessLineage()
        lineage.seed([(ProcessProgram(key: ProcessKey(pid: 650, pidversion: 1), path: "/bin/zsh"), 1)])
        return lineage
    }

    /// The shell forks on `open`'s pid, and the child hasn't exec'd as far as the table knows.
    ///
    /// - Returns: The table.
    private func forkedTable() -> ProcessLineage {
        let lineage = shellTable()
        lineage.fork(ProcessKey(open), from: ProcessKey(pid: 650, pidversion: 1), token: open.raw)
        return lineage
    }

    /// The shell runs `open`.
    ///
    /// - Returns: The table.
    private func openTable() -> ProcessLineage {
        let lineage = shellTable()
        let forked = ProcessKey(pid: openPID, pidversion: 1)
        lineage.fork(forked, from: ProcessKey(pid: 650, pidversion: 1))
        lineage.exec(ProcessProgram(key: ProcessKey(open), path: "/usr/bin/open"), replacing: forked, token: open.raw,
                     at: 0)
        return lineage
    }

    /// An upgrader that reads at once, and fails the test if it reads a path.
    ///
    /// - Parameters:
    ///   - record: Launch Services' record.
    ///   - lineage: The table.
    /// - Returns: The upgrader.
    private func upgrader(_ record: LaunchServicesRecord, _ lineage: ProcessLineage) -> LaunchedByParentUpgrader {
        LaunchedByParentUpgrader(reader: FakeLaunchServicesReader { _, _ in record }, delays: [0], lineage: lineage,
                                 path: noPaths())
    }

    /// Look up who launched the app.
    ///
    /// - Parameters:
    ///   - lineage: The table.
    ///   - launcher: The launcher's pid in the record.
    ///   - time: The app's exec's time.
    /// - Returns: The answer.
    /// - Throws: If the lookup never ends.
    private func lookUp(_ lineage: ProcessLineage, launcher: pid_t? = nil,
                        at time: UInt64 = 100) throws -> LaunchedByParent? {
        let upgrader = upgrader(record(launcher: launcher ?? openPID), lineage)
        return try awaitCallback(timeout: 5) { upgrader.lookUp(.appJob(), of: app, at: time, completion: $0) }
    }

    /// The answer for a launch by ``open``.
    ///
    /// - Parameter path: The launcher's path. `nil` names its pid alone.
    /// - Returns: The answer.
    private func launched(by path: String?) -> LaunchedByParent {
        LaunchedByParent(source: .launchServices, audit_token: path == nil ? nil : open, pid: openPID, path: path,
                         launchd_job: .init(label: Self.lineageAppLabel), resolved_by: .securityExtension)
    }

    /// The launcher is named by the program the table knows its pid runs, whether it runs still or has just exited.
    /// The job's label is kept.
    func testARememberedLauncherIsNamed() throws {
        let lineage = openTable()
        XCTAssertEqual(try lookUp(lineage), launched(by: "/usr/bin/open"))
        lineage.exit(ProcessKey(open), at: 0)
        XCTAssertEqual(try lookUp(lineage), launched(by: "/usr/bin/open"), "Lingering")
    }

    /// A pid the table has nothing for, or only a fork's program that an exec may not have replaced yet, is named by
    /// its pid alone, and the launched-by chain doesn't follow it.
    func testAnUnsureLauncherIsNamedByItsPIDAlone() throws {
        let behind = forkedTable()
        behind.told(upTo: 99)
        for lineage in [shellTable(), behind] {
            let answer = try lookUp(lineage)
            XCTAssertEqual(answer, launched(by: nil))
            XCTAssertNil(ProcessLineage.launcher(answer))
        }
    }

    /// A fork's program is the launcher's once the table's client was told of an event as late as the app's exec:
    /// the launcher never exec'd.
    func testAForkThatNeverExecdIsNamed() throws {
        let lineage = forkedTable()
        lineage.told(upTo: 100)
        XCTAssertEqual(try lookUp(lineage), launched(by: "/bin/zsh"))
    }

    /// The record's launcher replaces only a launchd job's answer, and is never pid 1, pid 0 or the app itself.
    func testSomeLaunchersAreRefused() throws {
        var responsible = LaunchedByParent.appJob()
        responsible.source = .responsibleProcess
        XCTAssertNil(responsible.upgraded(with: record(launcher: openPID), for: app, path: noPaths()))
        for pid in [1, 0, appPID] {
            XCTAssertNil(try lookUp(openTable(), launcher: pid), "\(pid)")
        }
    }

    /// The held exec leaves with the launcher's token and path, and a rule on the launched-by chain matches it once
    /// it's stamped again.
    func testAHeldExecLeavesWithTheRememberedLauncher() throws {
        let rule = ownIndicator("Launched by open", #"es_event_type == "ES_EVENT_TYPE_NOTIFY_EXEC" AND "#
                                + #"launched_by.parent.executable.path == "/usr/bin/open""#)
        let indicators = CompiledIndicators([rule])
        XCTAssertTrue(indicators.problems.isEmpty, "\(indicators.problems.map(\.reason))")
        let lineage = openTable(), emitted = EmittedEvents()
        var exec = appExec(try importRecord(try esloggerExec(parent: (1, 1))), pid: appPID)
        lineage.note(exec, at: 0)
        var values = MessageValueCache()
        values.lineage = lineage
        indicators.stamp(&exec, values: &values)
        XCTAssertEqual(exec.indicators?.hits.map(\.id), [], "Launched by launchd so far")
        let hold = EventHold(eventClass: .process, upgrader: upgrader(record(launcher: openPID), lineage),
                             maxWait: 5, lineage: lineage, emit: emitted.append)
        hold.hold(exec, stampedWith: indicators, chains: nil)
        XCTAssertTrue(waitUntil { emitted.all.count == 1 })
        withExtendedLifetime(hold) {}
        let sent = try JSONDecoder().decode(Message.self, from: try XCTUnwrap(emitted.all.first).json)
        XCTAssertEqual(sent.createdLaunchedByParent, launched(by: "/usr/bin/open"))
        XCTAssertEqual(sent.indicators?.hits.map(\.id), [rule.id])
    }
}


// MARK: - A launcher Launch Services' notice names
extension LaunchedByParentLauncherTests {
    /// The app's `LSASN`.
    private var asn: UInt64 { 0x5_0001_2345 }

    /// Launch Services' record of the app on macOS 26 and 27, which names no launcher when `open` launched it.
    private var bare: LaunchServicesRecord {
        LaunchServicesRecord(token: app, launchedByLaunchServices: true, hasParentASN: false, asn: asn)
    }

    /// Look up who launched the app and wait for the answer.
    ///
    /// - Parameters:
    ///   - reader: Launch Services.
    ///   - lineage: The table, which has the notices.
    ///   - answer: The exec's answer.
    /// - Returns: The better answer, or `nil`.
    /// - Throws: If the lookup never ends.
    private func lookUp(_ reader: FakeLaunchServicesReader, _ lineage: ProcessLineage,
                        answer: LaunchedByParent = .appJob()) throws -> LaunchedByParent? {
        let upgrader = LaunchedByParentUpgrader(reader: reader, delays: [0, 0.01, 0.02], lineage: lineage,
                                                path: noPaths())
        return try awaitCallback(timeout: 5) { upgrader.lookUp(answer, of: app, at: 100, completion: $0) }
    }

    /// Launch Services' answer when no one is named.
    private var launchedByNoOne: LaunchedByParent {
        LaunchedByParent(source: .launchServices, audit_token: nil, path: nil,
                         launchd_job: .init(label: Self.lineageAppLabel), resolved_by: .securityExtension)
    }

    /// A notice that arrived before the record is read names the launcher, with the token and path the table
    /// remembers.
    func testANoticeThatHasArrivedNamesTheLauncher() throws {
        let lineage = openTable()
        lineage.noteLaunch(asn: asn, launcher: openPID, at: 0)
        XCTAssertEqual(try lookUp(FakeLaunchServicesReader { _, _ in self.bare }, lineage),
                       launched(by: "/usr/bin/open"))
    }

    /// A notice that arrives between two reads is used by the second, which is the last.
    func testANoticeBetweenTheReadsIsUsed() throws {
        let lineage = openTable()
        let reader = FakeLaunchServicesReader { _, attempt in
            guard attempt == 0 else { return self.bare }
            lineage.noteLaunch(asn: self.asn, launcher: self.openPID, at: 0)
            return nil
        }
        XCTAssertEqual(try lookUp(reader, lineage), launched(by: "/usr/bin/open"))
        XCTAssertEqual(reader.askedPIDs, [appPID, appPID])
    }

    /// Nothing waits for a notice: a record without one is the answer on the read that finds it, and nothing is read
    /// after.
    func testARecordWithoutANoticeIsNotWaitedOn() throws {
        let reader = FakeLaunchServicesReader { _, _ in self.bare }
        XCTAssertEqual(try lookUp(reader, openTable()), launchedByNoOne)
        Thread.sleep(forTimeInterval: 0.05)
        XCTAssertEqual(reader.askedPIDs, [appPID])
    }

    /// Only the notice of this launch counts: one with another `LSASN` doesn't, nor any when the record has none. A
    /// responsible process stays.
    func testOnlyTheLaunchsOwnNoticeCounts() throws {
        let lineage = openTable()
        lineage.noteLaunch(asn: asn + 1, launcher: openPID, at: 0)
        XCTAssertEqual(try lookUp(FakeLaunchServicesReader { _, _ in self.bare }, lineage), launchedByNoOne)
        lineage.noteLaunch(asn: asn, launcher: openPID, at: 0)
        var unnumbered = bare
        unnumbered.asn = nil
        XCTAssertEqual(try lookUp(FakeLaunchServicesReader { _, _ in unnumbered }, lineage), launchedByNoOne)
        var responsible = LaunchedByParent.appJob()
        responsible.source = .responsibleProcess
        XCTAssertNil(try lookUp(FakeLaunchServicesReader { _, _ in self.bare }, lineage, answer: responsible))
    }

    /// A notice is dropped once it has lingered, once 256 newer ones are kept, and with the table.
    func testNoticesAreDropped() {
        let lineage = ProcessLineage()
        lineage.noteLaunch(asn: 1, launcher: 700, at: 0)
        XCTAssertEqual(lineage.launcher(ofLaunch: 1), 700)
        lineage.exit(ProcessKey(open), at: ProcessLineage.lingers)
        XCTAssertNil(lineage.launcher(ofLaunch: 1), "Lingered")
        for index in 1...ProcessLineage.launchLimit + 1 {
            lineage.noteLaunch(asn: UInt64(index), launcher: Int32(index), at: 20)
        }
        XCTAssertNil(lineage.launcher(ofLaunch: 1), "The oldest")
        XCTAssertEqual(lineage.launcher(ofLaunch: 2), 2)
        lineage.removeAll()
        XCTAssertNil(lineage.launcher(ofLaunch: 2))
    }

    /// A notice's and a record's `LSASN` read as one number, the high part above the low.
    func testAnASNReadsAsOneNumber() throws {
        let asn = try XCTUnwrap(LaunchServicesReader.SPI.asn(95_077), "No _LSASNCreateWithPid")
        XCTAssertEqual(LaunchServicesReader.number(ofASN: asn), 1 << 32 | 95_077)
        let parent = try XCTUnwrap(LaunchServicesReader.SPI.asn(700))
        let data: NSDictionary = [LaunchServicesReader.Key.pid: 95_077, LaunchServicesReader.Key.parentASN: parent,
                                  LaunchServicesReader.Key.asn: asn]
        XCTAssertEqual(LaunchServicesLaunchNotices.notice(data),
                       LaunchNotice(app: 95_077, launcher: 700, asn: 1 << 32 | 95_077))
    }
}
