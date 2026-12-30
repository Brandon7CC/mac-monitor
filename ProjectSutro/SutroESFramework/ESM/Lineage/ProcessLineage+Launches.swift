//
//  ProcessLineage+Launches.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/30/26.
//

import Foundation


// MARK: - Who a process came from
extension ProcessLineage {
    /// The process that forked a program's process, as the fork linked them. It reads the program under its own key
    /// alone and never waits to be told of it.
    ///
    /// - Parameter key: The program.
    /// - Returns: The forking process's token and path, each when known, and its pid. `nil` when the table has no
    ///   program under the key, or no parent for it.
    func forker(of key: ProcessKey) -> (token: AuditToken?, path: String?, pid: Int32)? {
        lock.withLock {
            nodes[key]?.parent.map { parent in
                (parent.token.map { AuditToken(from: $0) }, parent.program.path.flatMap { $0.isEmpty ? nil : $0 },
                 parent.program.key.pid)
            }
        }
    }
}


// MARK: - Launch notices
extension ProcessLineage {
    /// Keep a launch notice for ``lingers`` seconds, and at most ``launchLimit`` of them.
    ///
    /// - Parameters:
    ///   - asn: The launched app's `LSASN`.
    ///   - launcher: The launcher's pid.
    ///   - now: The time, in seconds on any clock that doesn't go back.
    func noteLaunch(asn: UInt64, launcher: Int32, at now: TimeInterval) {
        lock.withLock {
            dropLaunches(at: now)
            if launches.count >= Self.launchLimit { launches.removeFirst() }
            launches.append((asn, launcher, now))
        }
    }

    /// The launcher a launch's notice named. It never waits for a notice to arrive.
    ///
    /// - Parameter asn: The launched app's `LSASN`.
    /// - Returns: The launcher's pid, or `nil` when no notice is kept for the launch.
    func launcher(ofLaunch asn: UInt64) -> Int32? {
        lock.withLock { launches.last { $0.asn == asn }?.launcher }
    }

    /// Drop the notices kept ``lingers`` seconds or longer. Call under the lock.
    ///
    /// - Parameter now: The time.
    func dropLaunches(at now: TimeInterval) {
        while let oldest = launches.first, oldest.at + Self.lingers <= now { launches.removeFirst() }
    }
}


// MARK: - A launcher known by its pid
extension ProcessLineage {
    /// The program a launcher known by its pid alone was running: the newest remembered for the pid. It never waits
    /// to be told of one.
    ///
    /// A program a fork gave the process is the parent's until the process execs, so it's taken only once the table's
    /// own client was told of an event as late as the launch, by when it has been told of any such exec.
    ///
    /// - Parameters:
    ///   - pid: The launcher's pid.
    ///   - time: The launched app's exec, on Endpoint Security's clock (`mach_time`).
    /// - Returns: Its token and path, or `nil` when the table isn't sure of both.
    func launcherProgram(of pid: Int32, before time: UInt64) -> (token: AuditToken, path: String)? {
        lock.withLock {
            guard let node = newest[pid], let path = node.program.path, !path.isEmpty, let token = node.token,
                  !node.isInherited || toldUpTo >= time else { return nil }
            return (AuditToken(from: token), path)
        }
    }
}


// MARK: - Launchers
extension ProcessLineage {
    /// Say who really caused a program to run, once it's known: Launch Services answers after an app's exec.
    ///
    /// - Parameters:
    ///   - launcher: The process that caused it to run, or `nil` for the one that forked it.
    ///   - key: The program.
    public func setLauncher(_ launcher: ProcessKey?, of key: ProcessKey) {
        lock.withLock {
            guard let node = nodes[key] else { return }
            setLauncher(launcher, on: node, replacing: node)
        }
    }

    /// Set a program's launcher, and keep the launcher's program with it. Call under the lock.
    ///
    /// - Parameters:
    ///   - launcher: The process that caused it to run, which is kept only when it isn't the one that forked it.
    ///   - node: The program.
    ///   - old: The program held under the same key until now, whose launcher's program is carried over when the
    ///     launcher is the same and has been forgotten since.
    func setLauncher(_ launcher: ProcessKey?, on node: Node, replacing old: Node?) {
        let launcher = launcher == node.parent?.program.key ? nil : launcher
        let program = launcher.flatMap { nodes[$0] ?? (old?.launcher == $0 ? old?.launcherNode : nil) }
        node.launcher = launcher
        node.launcherNode = program.flatMap { canKeep($0, with: node) ? $0 : nil }
    }

    /// Can a program keep its launcher's program? Not when that one leads back to it, which would keep both for
    /// good, nor when it leads to ``walkLimit`` programs, as an app that relaunches itself does in time.
    ///
    /// - Parameters:
    ///   - launcher: The launcher's program.
    ///   - node: The program that would keep it.
    /// - Returns: Whether it can.
    private func canKeep(_ launcher: Node, with node: Node) -> Bool {
        var pending = [launcher], walked = Set<ObjectIdentifier>()
        while let next = pending.popLast() {
            guard next !== node, walked.count < Self.walkLimit else { return false }
            guard walked.insert(ObjectIdentifier(next)).inserted else { continue }
            pending += [next.launcherNode, next.parent].compactMap { $0 }
        }
        return true
    }

    /// The next program up a chain. Call under the lock.
    ///
    /// - Parameters:
    ///   - node: A program.
    ///   - chain: The chain.
    /// - Returns: The program that forked it, or along the launched-by chain the one that caused it to run when
    ///   that's another the table knows. `nil` at launchd.
    func step(from node: Node, along chain: Chain) -> Node? {
        guard chain == .launchedBy, let launcher = node.launcher else { return node.parent }
        return node.launcherNode ?? (launcher.isRoot ? nil : find(launcher) ?? node.parent)
    }
}
