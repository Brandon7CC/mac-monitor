//
//  ProcessTree+System.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation
import EndpointSecurity


// MARK: - Reading the system
extension ProcessTree {
    /// What a tree reads from the system. Tests script it.
    struct Reads {
        /// A live process's parent pid and start time, in microseconds since 1970, or `nil` when it's gone.
        var bsd: (pid_t) -> (parent: pid_t, started: UInt64)?
        /// The executable of the process an audit token names, or `nil` when that process is gone or has exec'd
        /// since.
        var path: (audit_token_t) -> String? = { ProcessPath.of(AuditToken(from: $0)) }
        /// Did the image an audit token names come from an exec? `false` when that process is gone or has exec'd
        /// since, and for a fork still running its parent's image.
        var execd: (audit_token_t) -> Bool = { Reads.cameFromExec($0) }

        /// The system's: `proc_pidinfo` and `proc_pidpath_audittoken`.
        static var live: Reads { Reads(bsd: bsd(_:)) }

        /// A live process's parent and start time (`proc_pidinfo` with `PROC_PIDTBSDINFO`), as
        /// `es_process_t.start_time` has it.
        ///
        /// - Parameter pid: The process's pid.
        /// - Returns: Its parent's pid and its start time, or `nil` when it's gone.
        static func bsd(_ pid: pid_t) -> (parent: pid_t, started: UInt64)? {
            RunningProcesses.bsdInfo(of: pid).map {
                (Int32(bitPattern: $0.pbi_ppid), $0.pbi_start_tvsec * 1_000_000 + $0.pbi_start_tvusec)
            }
        }

        /// Did the image an audit token names come from an exec (`proc_pidinfo` and `proc_pidpath_audittoken`)? The
        /// kernel sets `PROC_FLAG_EXEC` when a process execs, and a fork doesn't inherit it. The flag is read before
        /// the token is checked, so an exec in between can't lend a fork's image the flag of the image after it.
        ///
        /// - Parameter token: The process's audit token.
        /// - Returns: Whether its image came from an exec, or `false` when it's gone or has exec'd since.
        static func cameFromExec(_ token: audit_token_t) -> Bool {
            guard let info = RunningProcesses.bsdInfo(of: audit_token_to_pid(token)),
                  info.pbi_flags & UInt32(PROC_FLAG_EXEC) != 0 else { return false }
            return ProcessPath.of(AuditToken(from: token)) != nil
        }
    }
}


// MARK: - Programs
extension ProcessTree {
    /// The programs whose new launches start trees, matched on exact bytes with nothing allocated: a name against an
    /// executable's last path component, a path against the whole path.
    struct ProgramSet: Sendable {
        /// The names and the paths, as bytes.
        private let names, paths: [[UInt8]]

        /// - Parameter programs: The names or paths. A value with a `/` is a path.
        init(_ programs: [String]) {
            let bytes = programs.filter { !$0.isEmpty }.map { Array($0.utf8) }
            names = bytes.filter { !$0.contains(UInt8(ascii: "/")) }
            paths = bytes.filter { $0.contains(UInt8(ascii: "/")) }
        }

        /// Is a path one of the programs?
        ///
        /// - Parameter path: An executable's or script's path.
        /// - Returns: Whether it matches a name or a path.
        func matches(_ path: es_string_token_t) -> Bool {
            guard !names.isEmpty || !paths.isEmpty, let data = path.data, path.length > 0 else { return false }
            if paths.contains(where: { path.holds($0, whole: true) }) { return true }
            let slash = UnsafeRawBufferPointer(start: data, count: path.length).lastIndex(of: UInt8(ascii: "/"))
            let name = slash.map { $0 + 1 } ?? 0
            return names.contains { path.holds($0, at: name, whole: true) }
        }

        /// Is a path read from the system one of the programs?
        ///
        /// - Parameter path: An executable's path.
        /// - Returns: Whether it matches a name or a path.
        func matches(_ path: String) -> Bool {
            var path = path
            return path.withUTF8 { bytes in
                bytes.withMemoryRebound(to: CChar.self) {
                    matches(es_string_token_t(length: $0.count, data: $0.baseAddress))
                }
            }
        }

        /// Does an exec start one of the programs: its target's executable, or the script it runs (message version 2
        /// and later)?
        ///
        /// - Parameters:
        ///   - exec: The exec.
        ///   - version: The message's version.
        /// - Returns: Whether either matches.
        func matches(_ exec: es_event_exec_t, version: UInt32) -> Bool {
            guard !names.isEmpty || !paths.isEmpty else { return false }
            if matches(exec.target.pointee.executable.pointee.path) { return true }
            guard version >= 2, let script = exec.script else { return false }
            return matches(script.pointee.path)
        }
    }
}


// MARK: - Comparing bytes in place
extension es_string_token_t {
    /// Does the token hold these bytes at an offset?
    ///
    /// - Parameters:
    ///   - bytes: The bytes.
    ///   - offset: Where in the token they start.
    ///   - whole: Must they run to the token's end?
    /// - Returns: Whether they're there.
    func holds(_ bytes: [UInt8], at offset: Int = 0, whole: Bool = false) -> Bool {
        guard let data, offset >= 0, whole ? length - offset == bytes.count : length - offset >= bytes.count else {
            return false
        }
        return bytes.withUnsafeBytes { memcmp(data + offset, $0.baseAddress, bytes.count) == 0 }
    }
}
