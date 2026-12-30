//
//  LaunchServicesRecord.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 10/5/26.
//

import Foundation


// MARK: - LaunchServices record
/// What LaunchServices knows about an app it launched: which process checked in, and who asked for the launch.
///
/// An app checks in with LaunchServices only once its own code runs, 2-5 ms after Endpoint Security reports its exec,
/// so the Security Extension holds the exec and reads it a little later (``EventHold``).
public struct LaunchServicesRecord: Hashable {
    /// `LSAuditToken`: the process that checked in. Its pid version tells this launch apart from a reused pid.
    public var token: AuditToken
    /// `LSLaunchedByLaunchServices`: did LaunchServices launch it?
    public var launchedByLaunchServices: Bool
    /// Does the record name a launcher (`LSParentASN`), whether or not LaunchServices still has the launcher's record?
    public var hasParentASN: Bool
    /// The `LSAuditToken` of the launcher `LSParentASN` names: the process that asked for the launch. `nil` without
    /// one, and once LaunchServices no longer has the launcher's record. It keeps that record a while after the
    /// launcher quits (40 s and more), so the launcher may be gone.
    public var parentToken: AuditToken?
    /// The launcher's executable, from its own record (`CFBundleExecutablePath`), which outlives the launcher: its
    /// pid can't name it once it quits. `nil` without the launcher's record, or a path in it.
    public var parentPath: String?
    /// The pid `LSParentASN` names, when it's a pid-type ASN and there's no token for the launcher. macOS 13 names
    /// `open` this way, which has no record of its own.
    public var parentPID: pid_t? = nil
    /// The app's `LSASN`, which this launch's notice carries too (``LaunchNotice/asn``).
    public var asn: UInt64? = nil
}


// MARK: - Reading records
/// Reads LaunchServices' records of the apps it launched.
///
/// The live reader is ``LaunchServicesReader``.
public protocol LaunchServicesReading: AnyObject {
    /// Launch Services' record of a process
    ///
    /// - Parameter pid: The process's pid.
    /// - Returns: The record, or `nil` when there's none yet (the app hasn't checked in), none any more, or it can't
    ///   be read.
    func record(forPID pid: pid_t) -> LaunchServicesRecord?
}


// MARK: - LSAuditToken
extension AuditToken {
    /// A token from an `LSAuditToken` value, with the zeroed `id` a ``LaunchedByParent`` stores its token with.
    ///
    /// - Parameter data: The value: `audit_token_t`'s 32 bytes.
    /// - Returns: `nil` when the value isn't 32 bytes.
    public init?(auditTokenData data: Data) {
        guard data.count == MemoryLayout<audit_token_t>.size else { return nil }
        self = AuditToken(from: data.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) }).rowKey
    }
}


// MARK: - Upgrading an answer
extension LaunchedByParent {
    /// This answer, improved with LaunchServices' record of the launch: the process that asked LaunchServices to
    /// launch the app (``Source/launchServices``), which comes before the responsible process.
    ///
    /// Only an answer that ``needsLaunchServices`` is improved, and only by a record of exactly this exec (its pid and
    /// pid version), so a reused pid can't lend another launch's launcher. The launchd job's label is kept.
    ///
    /// - A record that names a launcher gives that launcher, unless it's the target itself, named by the path its own
    ///   record holds: the launcher may have quit by now.
    /// - A record that names a launcher by its pid alone, or else this launch's notice, gives that launcher in place
    ///   of a ``Source/launchdJob`` answer, with the token and path of the program remembered for the pid, or the
    ///   pid alone.
    /// - A record that names a launcher LaunchServices has forgotten gives nothing: the answer stays, rather than
    ///   claiming no launcher was recorded.
    /// - A launch that recorded no launcher (`open` from a shell) gives ``Source/launchServices`` with no process, in
    ///   place of a ``Source/launchdJob`` answer. A ``Source/responsibleProcess`` answer stays: it names a process.
    ///
    /// - Parameters:
    ///   - record: LaunchServices' record of the target's pid.
    ///   - target: The exec target's audit token.
    ///   - noticed: The launcher's pid as this launch's notice names it (``LaunchNotice``), when one has arrived.
    ///   - program: The token and path remembered for a launcher's pid, or `nil` when none is sure. It's never read
    ///     from the live process, which may have exec'd or exited.
    ///   - path: Names the launcher's executable from its pid and token when its record holds no path. A launcher that
    ///     has quit is named by nothing, or by whatever process reused its pid.
    /// - Returns: The improved answer, resolved by ``ResolvedBy/securityExtension``, or `nil` when the record doesn't
    ///   improve this one.
    func upgraded(with record: LaunchServicesRecord, for target: AuditToken, noticed: pid_t? = nil,
                  program: (pid_t) -> (token: AuditToken, path: String)? = { _ in nil },
                  path: (Int32, AuditToken?) -> String?) -> LaunchedByParent? {
        guard needsLaunchServices, record.token.isSameProcess(as: target) else { return nil }
        if let launcher = record.parentToken {
            guard launcher.pid > 0, !launcher.isSameProcess(as: target) else { return nil }
            return LaunchedByParent(source: .launchServices, audit_token: launcher,
                                    path: record.parentPath ?? path(launcher.pid, launcher), launchd_job: launchd_job,
                                    resolved_by: .securityExtension)
        }
        guard record.launchedByLaunchServices, source == .launchdJob else { return nil }
        if let pid = record.parentPID ?? noticed, pid > Self.launchdPID, pid != target.pid {
            let launcher = program(pid)
            return LaunchedByParent(source: .launchServices, audit_token: launcher?.token, pid: pid,
                                    path: launcher?.path, launchd_job: launchd_job, resolved_by: .securityExtension)
        }
        guard !record.hasParentASN else { return nil }
        return LaunchedByParent(source: .launchServices, audit_token: nil, pid: nil, path: nil,
                                launchd_job: launchd_job, resolved_by: .securityExtension)
    }
}
