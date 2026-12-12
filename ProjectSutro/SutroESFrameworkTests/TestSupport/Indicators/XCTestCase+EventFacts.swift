//
//  XCTestCase+EventFacts.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/11/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Records to start an indicator from
extension XCTestCase {
    /// Collections for Start from an Event's tests: download tools, which hold `curl`, and shells.
    var factCollections: IndicatorCollections {
        get throws {
            try IndicatorCollections([
                IndicatorCollection(name: "download_tool_names", holds: .processes,
                                    entries: [.init(.literal, "curl"), .init(.literal, "wget")]),
                IndicatorCollection(name: "shell_names", holds: .processes,
                                    entries: [.init(.literal, "zsh"), .init(.literal, "bash")])
            ])
        }
    }

    /// - Parameter record: A record.
    /// - Returns: Its facts, with the tests' collections (``factCollections``).
    /// - Throws: If the record has no event or the collections can't be made.
    func factSet(_ record: [String: Any]) throws -> IndicatorFactSet {
        try XCTUnwrap(IndicatorFactSet(record: record, collections: IndicatorFactCollections(factCollections)))
    }

    /// A record as Export telemetry writes one, read back as `JSONSerialization` reads it, so its numbers and
    /// Booleans are `NSNumber`s as the app's are. An event with no target path has "Not supported" there, as the store
    /// writes it.
    ///
    /// - Parameters:
    ///   - key: The event's key under `event`.
    ///   - event: The event's own values.
    ///   - process: The initiating process's executable path.
    ///   - pid: Its pid. Its pidversion is the same number.
    ///   - session: Its session.
    ///   - targetPath: The record's `target_path`, or `nil` for none, written "Not supported".
    /// - Returns: The record.
    /// - Throws: If it can't be written or read.
    func factRecord(_ key: String, _ event: [String: Any], process: String = "/bin/zsh", pid: Int = 4120,
                    session: Int = 100_012, targetPath: String? = nil) throws -> [String: Any] {
        var record: [String: Any] = [
            "event": [key: event], "time": "2026-12-11T17:42:08.311Z", "version": 1, "mach_time": 1,
            "process": [
                "executable": ["path": process, "name": (process as NSString).lastPathComponent],
                "signing_id": "com.apple." + (process as NSString).lastPathComponent, "team_id": NSNull(),
                "is_platform_binary": true, "pid": pid, "session_id": session, "group_id": pid,
                "audit_token": ["pid": pid, "pidversion": pid, "euid": 501]
            ] as [String: Any]
        ]
        record["target_path"] = targetPath ?? MessageValues.notSupported
        let data = try JSONSerialization.data(withJSONObject: record)
        return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
    }

    /// - Parameters:
    ///   - program: The program run.
    ///   - process: The process that ran it.
    ///   - pid: The process's pid.
    ///   - session: Its session.
    /// - Returns: An exec's record: `zsh` running `curl` with a command line unless given others.
    /// - Throws: If it can't be written or read.
    func execFactRecord(_ program: String = "/usr/bin/curl", by process: String = "/bin/zsh", pid: Int = 4120,
                        session: Int = 100_012) throws -> [String: Any] {
        let name = (program as NSString).lastPathComponent
        return try factRecord("exec", [
            "target": [
                "executable": ["path": program, "name": name], "signing_id": "com.apple." + name,
                "team_id": NSNull(), "euid": 501, "ruid": 501, "is_adhoc_signed": false, "pid": pid + 1,
                "session_id": session, "audit_token": ["pid": pid + 1, "pidversion": pid + 1]
            ] as [String: Any],
            "command_line": "\(name) -sL -o /private/tmp/report.txt https://example.com/r",
            "args": [name, "-sL"]
        ], process: process, pid: pid, session: session, targetPath: program)
    }

    /// - Parameters:
    ///   - path: The file.
    ///   - pid: The writing process's pid.
    ///   - session: Its session.
    /// - Returns: `curl` closing a file it wrote, a Mach-O executable.
    /// - Throws: If it can't be written or read.
    func closeFactRecord(_ path: String = "/private/tmp/update", pid: Int = 4122,
                         session: Int = 100_012) throws -> [String: Any] {
        try factRecord("close", [
            "modified": true, "file_type": "com.apple.mach-o-executable", "mach_o_type": "MH_EXECUTE",
            "target": ["path": path, "name": (path as NSString).lastPathComponent]
        ], process: "/usr/bin/curl", pid: pid, session: session, targetPath: path)
    }

    /// - Parameters:
    ///   - pid: The forking process's pid.
    ///   - session: Its session.
    /// - Returns: `zsh` forking, an event with no target path.
    /// - Throws: If it can't be written or read.
    func forkFactRecord(pid: Int = 4120, session: Int = 100_012) throws -> [String: Any] {
        try factRecord("fork", ["child": ["executable": ["path": "/bin/zsh", "name": "zsh"], "pid": pid + 1]],
                       pid: pid, session: session)
    }

    /// - Parameters:
    ///   - process: The process that connected.
    ///   - pid: Its pid.
    ///   - session: Its session.
    /// - Returns: A flow to `example.com`, which has no target path.
    /// - Throws: If it can't be written or read.
    func flowFactRecord(by process: String = "/usr/bin/curl", pid: Int = 4122,
                        session: Int = 100_012) throws -> [String: Any] {
        try factRecord("new_flow", ["remote_hostname": "example.com", "direction": "outbound",
                                    "socket_protocol_string": "TCP"], process: process, pid: pid, session: session)
    }
}
