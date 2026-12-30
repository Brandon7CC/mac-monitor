//
//  RawMessageFixture+Tree.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
import EndpointSecurity
@testable import SutroESFramework


// MARK: - Processes in a tree
/// A process as the process tree's tests describe one: its pid, its start time and its parents.
struct TreeProcess {
    /// The pid.
    var pid: Int32
    /// When it was forked, in microseconds since 1970: `es_process_t.start_time`.
    var started: UInt64 = 0
    /// The Unix parent's pid: `ppid` and `parent_audit_token`.
    var parent: Int32 = 1
    /// The responsible process's pid, or `nil` for the process itself.
    var responsible: Int32?
    /// `original_ppid`, or `nil` for the parent's pid.
    var originalPPID: Int32?
    /// The executable.
    var path = "/usr/bin/true"
    /// The pid version, which each exec raises.
    var pidversion: UInt32 = 1
    /// The parent's pid version, as `parent_audit_token` names the parent's image.
    var parentPidversion: UInt32 = 1
    /// Is it a platform binary?
    var platform = true

    /// A tree's root, `--tree 100`.
    static let shell = TreeProcess(pid: 100, started: 1_000, path: "/bin/zsh")
    /// The root's child.
    static let child = TreeProcess(pid: 200, started: 2_000, parent: 100, pidversion: 2)
    /// A process outside the tree.
    static let outsider = TreeProcess(pid: 300, started: 3_000)

    /// Its identity in a tree.
    var identity: ProcessTree.Identity {
        ProcessTree.Identity(pid: pid, started: started)
    }
}


extension RawMessageFixture {
    /// A process as a ``TreeProcess`` describes it.
    ///
    /// - Parameter described: The process.
    /// - Returns: The process, owned by the fixture.
    func process(_ described: TreeProcess) -> UnsafeMutablePointer<es_process_t> {
        let made = process(path: described.path, platform: described.platform, pid: described.pid)
        made.pointee.audit_token = Self.auditToken(pid: described.pid, pidversion: described.pidversion)
        made.pointee.ppid = described.parent
        made.pointee.original_ppid = described.originalPPID ?? described.parent
        made.pointee.parent_audit_token = Self.auditToken(pid: described.parent, pidversion: described.parentPidversion)
        made.pointee.responsible_audit_token = Self.auditToken(pid: described.responsible ?? described.pid)
        made.pointee.start_time = timeval(tv_sec: Int(described.started / 1_000_000),
                                          tv_usec: Int32(described.started % 1_000_000))
        return made
    }
}


extension XCTestCase {
    /// A message by a process, whose event is all zeros.
    ///
    /// - Parameters:
    ///   - type: The event's type.
    ///   - process: The initiating process.
    ///   - machTime: The message's `mach_time`.
    ///   - global: The message's `global_seq_num`.
    /// - Returns: The message.
    func message(_ type: es_event_type_t, by process: TreeProcess, machTime: UInt64 = 1,
                 global: UInt64 = 0) -> RawMessageFixture {
        let message = rawMessage(type: type)
        message.message.pointee.process = message.process(process)
        message.message.pointee.mach_time = machTime
        message.message.pointee.global_seq_num = global
        return message
    }

    /// Does a tree admit an event of a process?
    ///
    /// - Parameters:
    ///   - tree: The tree.
    ///   - process: The event's process.
    ///   - machTime: The event's `mach_time`.
    /// - Returns: Whether it's in.
    func admits(_ tree: ProcessTree, _ process: TreeProcess, machTime: UInt64 = 1) -> Bool {
        tree.admits(message(ES_EVENT_TYPE_NOTIFY_OPEN, by: process, machTime: machTime).raw)
    }

    /// A fork message.
    ///
    /// - Parameters:
    ///   - child: The child.
    ///   - parent: The forking process.
    /// - Returns: The message.
    func forkMessage(of child: TreeProcess, by parent: TreeProcess) -> RawMessageFixture {
        let message = self.message(ES_EVENT_TYPE_NOTIFY_FORK, by: parent)
        message.message.pointee.event.fork.child = message.process(child)
        return message
    }

    /// An exec message.
    ///
    /// - Parameters:
    ///   - target: The new image.
    ///   - instigator: The image before it.
    ///   - script: The script the exec runs, if any.
    ///   - machTime: The message's `mach_time`.
    /// - Returns: The message.
    func execMessage(of target: TreeProcess, by instigator: TreeProcess, script: String? = nil,
                     machTime: UInt64 = 1) -> RawMessageFixture {
        let message = self.message(ES_EVENT_TYPE_NOTIFY_EXEC, by: instigator, machTime: machTime)
        message.message.pointee.event.exec.target = message.process(target)
        message.message.pointee.event.exec.script = script.map(message.file)
        return message
    }
}
