//
//  LaunchedByParentCaptureTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 10/5/26.
//

import XCTest
import EndpointSecurity
@testable import SutroESFramework


// MARK: - Stamping the launched-by parent
/// Pins how the Security Extension stamps a created process's launched-by parent as it serializes an exec or fork, and
/// only then: from the message's own fields, without changing how the event streams.
final class LaunchedByParentCaptureTests: XCTestCase {
    /// A shell, and the terminal app it runs in.
    private let shell = RawMessageFixture.auditToken(pid: 401, pidversion: 4010)
    private let terminal = RawMessageFixture.auditToken(pid: 300, pidversion: 3000)
    /// A process lane, new for each test: it remembers the processes its events named.
    private let lane = LaneContext(eventClass: .process, sensorID: "SENSOR", encoder: StreamingJSONEncoder())
    
    /// The shell's fork of pid 402, which stays alive until the test ends.
    ///
    /// - Returns: The message's fixture.
    private func shellFork() -> RawMessageFixture {
        let fixture = rawMessage(type: ES_EVENT_TYPE_NOTIFY_FORK)
        fixture.fork(childPID: 402, parent: shell, responsible: terminal)
        return fixture
    }
    
    /// Serialize a message in ``lane``.
    ///
    /// - Parameters:
    ///   - fixture: The message.
    ///   - serializer: The serializer.
    /// - Returns: The event's JSON object.
    /// - Throws: An `XCTest` failure if it wasn't serialized, or the error parsing it.
    private func serialize(_ fixture: RawMessageFixture, with serializer: MessageSerializer) throws -> [String: Any] {
        let json = try XCTUnwrap(serializer.serialize(fixture.raw, in: lane))
        return try jsonObject(json)
    }
    
    /// A fork's child is stamped with its Unix parent, the forking process, named by its executable: no path is read.
    func testSerializerStampsFork() throws {
        let object = try serialize(shellFork(), with: MessageSerializer(processPath: noPaths()))
        let fork = try XCTUnwrap(try event("fork", in: object)["_0"] as? [String: Any])
        let launchedByParent = try XCTUnwrap(fork["launched_by_parent"] as? [String: Any])
        XCTAssertEqual(launchedByParent["source"] as? String, "unix_parent")
        XCTAssertEqual(launchedByParent["pid"] as? Int, 401)
        XCTAssertEqual(launchedByParent["path"] as? String, "/usr/bin/true")
        XCTAssertEqual(launchedByParent["resolved_by"] as? String, "security_extension")
        XCTAssertTrue(launchedByParent["launchd_job"] is NSNull)
        let token = try XCTUnwrap(launchedByParent["audit_token"] as? [String: Any])
        XCTAssertEqual(token["pidversion"] as? Int, 4010)
        XCTAssertNil(token["id"])
    }
    
    /// A lane names a launched-by parent from the processes its execs and forks named before, and reads the path of one
    /// it hasn't seen only once.
    func testLaneRemembersProcessPaths() throws {
        var reads: [Int32] = []
        let serializer = MessageSerializer(processPath: { pid, _ in
            reads.append(pid)
            return "/read/\(pid)"
        })
        /// The responsible process's path stamped on a launchd fork of `child`.
        func responsiblePath(child: Int32, responsible: audit_token_t) throws -> String? {
            let fixture = rawMessage(type: ES_EVENT_TYPE_NOTIFY_FORK)
            fixture.fork(childPID: child, parent: RawMessageFixture.auditToken(pid: 1, pidversion: 1),
                         responsible: responsible)
            let json = try XCTUnwrap(serializer.serialize(fixture.raw, in: lane))
            let message = try JSONDecoder().decode(Message.self, from: json)
            let launchedByParent = try XCTUnwrap(message.createdLaunchedByParent)
            XCTAssertEqual(launchedByParent.source, .responsibleProcess)
            return launchedByParent.path
        }
        
        /// An app forks: the lane remembers it, and names it as an XPC service's responsible process.
        let app = RawMessageFixture.auditToken(pid: 500, pidversion: 5000)
        let appFork = rawMessage(type: ES_EVENT_TYPE_NOTIFY_FORK)
        appFork.fork(childPID: 501, parent: app, responsible: app)
        XCTAssertNotNil(serializer.serialize(appFork.raw, in: lane))
        XCTAssertEqual(try responsiblePath(child: 420, responsible: app), "/usr/bin/true")
        /// A responsible process the lane hasn't seen is read once.
        let other = RawMessageFixture.auditToken(pid: 600, pidversion: 6000)
        XCTAssertEqual(try responsiblePath(child: 421, responsible: other), "/read/600")
        XCTAssertEqual(try responsiblePath(child: 422, responsible: other), "/read/600")
        XCTAssertEqual(reads, [600])
    }
    
    /// Events that create no process carry no launched-by parent at all.
    func testOtherEventsHaveNone() throws {
        let exit = rawMessage(type: ES_EVENT_TYPE_NOTIFY_EXIT)
        let open = rawMessage(type: ES_EVENT_TYPE_NOTIFY_OPEN)
        open.message.pointee.event.open.file = open.file("/private/tmp/example")
        for fixture in [exit, open] {
            let json = try XCTUnwrap(MessageSerializer(processPath: noPaths()).serialize(fixture.raw, in: lane))
            XCTAssertFalse(String(decoding: json, as: UTF8.self).contains("launched_by_parent"))
        }
    }
    
    /// Through a capture session, the process client's fork reaches `emit` stamped.
    func testThroughASession() throws {
        let factory = FakeEndpointSecurityClientFactory()
        let emitted = EmittedEvents()
        let session = try CaptureSession(CaptureConfiguration(label: "Test"), clients: factory,
                                         serializer: MessageSerializer(processPath: noPaths()),
                                         sensorID: { "SENSOR" }, emit: emitted.append)
        session.isRecording = true
        factory.client(.process).deliver(shellFork())
        let event = try XCTUnwrap(emitted.all.first)
        XCTAssertEqual(event.eventClass, .process)
        XCTAssertEqual(try JSONDecoder().decode(Message.self, from: event.json).createdLaunchedByParent, .shell())
    }
    
    /// A message with a launched-by parent, named or not, streams exactly as `JSONEncoder` writes it.
    func testStreamsLikeJSONEncoder() throws {
        let unnamed = LaunchedByParent(source: .launchServices, audit_token: nil, path: nil, resolved_by: .app)
        let job = LaunchedByParent.appJob(label: "com.example.agent")
        let fork = Message(from: shellFork().raw)
        let exec = try importRecord(try esloggerExec(parent: (1, 1), env: ["XPC_SERVICE_NAME=com.example.agent"]))
        let encoder = StreamingJSONEncoder()
        for (base, name) in [(fork, "fork"), (exec, "exec")] {
            for launchedByParent in [.shell(), unnamed, job] {
                var message = base
                message.setLaunchedByParent(launchedByParent)
                let streamed = try encoder.encode(message)
                XCTAssertFalse(encoder.state.pointee.isUnstreamable, name)
                XCTAssertEqual(try JSONCanonicalForm.canonical(streamed),
                               try JSONCanonicalForm.canonical(try JSONEncoder().encode(message)), name)
                XCTAssertEqual(try JSONDecoder().decode(Message.self, from: streamed).createdLaunchedByParent,
                               launchedByParent)
            }
        }
    }
    
    /// An exec (read from eslogger's JSON: a test can't build one from a raw message) gets its answer from the same
    /// resolution, and keeps the answer it has.
    func testExecIsResolvedOnce() throws {
        var exec = try importRecord(try esloggerExec(parent: (401, 4010), env: ["XPC_SERVICE_NAME=com.example.agent"]))
        XCTAssertNil(exec.createdLaunchedByParent, "eslogger's exec carries none")
        exec.resolveLaunchedByParent(by: .securityExtension) { pid, _ in "/path/of/\(pid)" }
        let expected = LaunchedByParent.shell(token: .fixture(pid: 401, pidversion: 4010, asid: 100_001),
                                              path: "/path/of/401")
        XCTAssertEqual(exec.createdLaunchedByParent, expected)
        exec.resolveLaunchedByParent(by: .app, path: noPaths())
        XCTAssertEqual(exec.createdLaunchedByParent, expected)
        
        var exit = try importRecord(try fixtureObject("eslogger-exit.jsonl"))
        exit.resolveLaunchedByParent(by: .securityExtension, path: noPaths())
        XCTAssertNil(exit.createdLaunchedByParent)
    }
    
    /// A direct launchd child names its job only when launchd's `xpcproxy` exec'd it: a job's program that execs
    /// again, or a copy of `xpcproxy` that isn't a platform binary, set the label themselves.
    func testOnlyXPCProxyNamesAJob() throws {
        let record = try esloggerExec(parent: (1, 1), env: ["XPC_SERVICE_NAME=com.example.agent"])
        let execs = [(execedByXPCProxy(record), true), (record, false),
                     (execedByXPCProxy(record, platform: false), false)]
        for (made, namesJob) in execs {
            var exec = try importRecord(made)
            exec.resolveLaunchedByParent(by: .securityExtension, path: noPaths())
            let answer = try XCTUnwrap(exec.createdLaunchedByParent)
            XCTAssertEqual(answer.source, namesJob ? .launchdJob : .unixParent)
            XCTAssertEqual(answer.launchd_job?.label, namesJob ? "com.example.agent" : nil)
            XCTAssertTrue(answer.isLaunchd)
        }
    }
}


// MARK: - A parent launchd adopted the process from
extension LaunchedByParentCaptureTests {
    /// The process lane's context with a lineage table.
    ///
    /// - Parameter lineage: The table.
    /// - Returns: The context.
    private func lane(_ lineage: ProcessLineage) -> LaneContext {
        LaneContext(eventClass: .process, sensorID: "SENSOR", encoder: StreamingJSONEncoder(), lineage: lineage)
    }

    /// Serialize an event built from a record, as the lane does.
    ///
    /// - Parameters:
    ///   - event: The event.
    ///   - lineage: The lane's table.
    /// - Returns: Its launched-by parent as sent.
    /// - Throws: An `XCTest` failure if it wasn't encoded, or the error decoding it.
    @discardableResult
    private func send(_ event: Message, noting lineage: ProcessLineage) throws -> LaunchedByParent? {
        let isFork = if case .fork = event.event { true } else { false }
        let raw = rawMessage(type: isFork ? ES_EVENT_TYPE_NOTIFY_FORK : ES_EVENT_TYPE_NOTIFY_EXEC)
        guard case .json(let data)? = MessageSerializer(processPath: { _, _ in nil })
            .serialize(event, of: raw.message, in: lane(lineage)) else {
            XCTFail("Not encoded")
            return nil
        }
        return try JSONDecoder().decode(Message.self, from: data).createdLaunchedByParent
    }

    /// The exec of the shell's child, pid 402, after the shell (401) exited and launchd adopted the child.
    ///
    /// - Returns: The exec.
    /// - Throws: The error reading the record.
    private func orphanExec() throws -> Message {
        let child = try esloggerProcess(pid: 402, pidversion: 4020, path: "/bin/zsh", parent: (1, 7),
                                        originalPPID: 401)
        let target = try esloggerProcess(pid: 402, pidversion: 4021, path: "/usr/bin/true", parent: (1, 7),
                                         originalPPID: 401)
        return try execMessage(by: child, of: target)
    }

    /// The shell's token, in audit session 100001.
    private var adoptedShell: AuditToken { .fixture(pid: 401, pidversion: 4010, asid: 100_001) }

    /// A table the lineage client told of the shell and its fork.
    ///
    /// - Returns: The table.
    private func toldByTheClient() -> ProcessLineage {
        let lineage = ProcessLineage()
        let shell = ProcessKey(adoptedShell)
        lineage.exec(ProcessProgram(key: shell, path: "/bin/zsh"),
                     replacing: ProcessKey(pid: 401, pidversion: 4009), token: adoptedShell.raw, at: 0)
        lineage.fork(ProcessKey(pid: 402, pidversion: 4020), from: shell)
        return lineage
    }

    /// An orphan's parent is named by its token and path, from the program the table knows forked it.
    ///
    /// - Throws: The error reading a record.
    func testAnAdoptedProcessesParentIsNamedFromTheTable() throws {
        let lineage = toldByTheClient()
        lineage.exit(ProcessKey(adoptedShell), at: ProcessInfo.processInfo.systemUptime)
        XCTAssertEqual(try send(try orphanExec(), noting: lineage),
                       .shell(token: adoptedShell, path: "/bin/zsh"))
    }

    /// The lane's own events tell the table each process's token, so a table no client told names the parent too.
    ///
    /// - Throws: The error reading a record.
    func testTheLaneTellsTheTableEachToken() throws {
        let lineage = ProcessLineage()
        let shell = try esloggerProcess(pid: 401, pidversion: 4010, path: "/bin/zsh", parent: (1, 7))
        let login = try esloggerProcess(pid: 401, pidversion: 4009, path: "/usr/bin/login", parent: (1, 7))
        try send(try execMessage(by: login, of: shell), noting: lineage)
        let child = try esloggerProcess(pid: 402, pidversion: 4020, path: "/bin/zsh", parent: (401, 4010))
        try send(try forkMessage(by: shell, of: child), noting: lineage)
        XCTAssertEqual(try send(try orphanExec(), noting: lineage),
                       .shell(token: adoptedShell, path: "/bin/zsh"))
    }

    /// The link to the parent was made at the fork, so a process that reuses its pid long after isn't taken for it.
    ///
    /// - Throws: The error reading a record.
    func testAReusedPIDIsNotTheAdoptedProcessesParent() throws {
        let lineage = toldByTheClient()
        let now = ProcessInfo.processInfo.systemUptime
        lineage.exit(ProcessKey(adoptedShell), at: now - ProcessLineage.lingers - 1)
        lineage.exec(ProcessProgram(key: ProcessKey(pid: 401, pidversion: 9000), path: "/usr/bin/other"),
                     replacing: ProcessKey(pid: 401, pidversion: 8999),
                     token: AuditToken.fixture(pid: 401, pidversion: 9000).raw, at: now)
        XCTAssertNil(lineage.program(ProcessKey(adoptedShell)), "Forgotten")
        XCTAssertEqual(try send(try orphanExec(), noting: lineage),
                       .shell(token: adoptedShell, path: "/bin/zsh"))
    }

    /// Without a parent the table linked to the fork, or one with the pid the exec names, only the pid is known.
    ///
    /// - Throws: The error reading a record.
    func testAnAdoptedProcessWithoutAKnownForkKeepsItsPIDAlone() throws {
        let pidOnly = LaunchedByParent(source: .unixParent, audit_token: nil, pid: 401, path: nil,
                                       resolved_by: .securityExtension)
        XCTAssertEqual(try send(try orphanExec(), noting: ProcessLineage()), pidOnly, "No node")
        let other = ProcessLineage()
        other.seed([(ProcessProgram(key: ProcessKey(pid: 500, pidversion: 1), path: "/bin/bash"), 1)])
        other.fork(ProcessKey(pid: 402, pidversion: 4020), from: ProcessKey(pid: 500, pidversion: 1))
        XCTAssertEqual(try send(try orphanExec(), noting: other), pidOnly, "Another parent")
        let seeded = ProcessLineage()
        seeded.seed([(ProcessProgram(key: ProcessKey(pid: 402, pidversion: 4020), path: "/bin/zsh"), 1)])
        XCTAssertEqual(try send(try orphanExec(), noting: seeded), pidOnly, "Adopted before the capture")
    }
}
