//
//  LineageMonitor.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 11/17/26.
//

import Foundation
import EndpointSecurity
import OSLog
import os


// MARK: - Lineage monitor
/// Keeps ``ProcessLineage`` told of every fork, exec and exit, with an Endpoint Security client of its own
/// (Security Extension context).
///
/// A capture session's clients can't be relied on for this: a session subscribes to what someone chose, mutes
/// paths, and builds no events while it isn't recording. This client subscribes to the three events and mutes
/// nothing but the Security Extension itself, so the table is whole whatever the sessions do.
///
/// Starting it subscribes first and then adds the processes already running (``RunningProcesses``), off the
/// caller's queue, so no process is missed between the two. A capture session waits for them before its lanes
/// take events (``waitUntilSeeded(timeout:)``).
///
/// Capture sessions share one (``shared``): its client runs while any of them captures (``acquire()``,
/// ``release()``), and counts against Endpoint Security's limit only then. Nothing runs while no session captures and
/// no tree is watched.
///
/// It also tells each stream's process tree (``watch(_:)``) of every fork, exec and exit, after the table. While a
/// capture session holds it, or a watched tree follows Launched by parent, it hears Launch Services' launch notices
/// too, and tells the table and the trees which process launched each app.
///
/// **Threading:** thread-safe. The client's handler runs on the client's own queue.
public final class LineageMonitor: @unchecked Sendable {
    /// The one the Security Extension's capture sessions share.
    public static let shared = LineageMonitor()

    /// The table it keeps.
    public let lineage: ProcessLineage
    private let factory: any EndpointSecurityClientFactory
    private let clock: () -> TimeInterval
    private let running: () -> [ProcessLineage.Running]
    private let arguments: ProcessLineage.ArgumentReader
    /// Guards ``client``, ``users`` and ``listening``. It's held across Endpoint Security's calls, and never across
    /// Launch Services'.
    private let lock = NSLock()
    private var client: (any EndpointSecurityClient)?
    /// Whether it's told of events, apart from ``lock``, so asking never waits on Endpoint Security.
    private let told = OSAllocatedUnfairLock(initialState: false)
    /// How many capture sessions hold it running.
    private var users = 0
    /// Launch Services' launch notices, or `nil` for none.
    private let notices: (any LaunchNoticeSource)?
    /// Whether it hears ``notices``, as last decided.
    private var listening = false
    /// Starts and stops ``notices`` outside ``lock``, one call at a time, in the order they were decided.
    private let noticeCalls = DispatchQueue(label: "com.swiftlydetecting.sutro.lineage-notices", qos: .utility)
    /// The process trees it tells of each message. A leaf lock: the handler copies the list out before it calls them.
    private let trees = OSAllocatedUnfairLock<[ProcessTree]>(initialState: [])
    private let seeding = DispatchQueue(label: "com.swiftlydetecting.sutro.lineage-seed", qos: .utility)
    /// Entered at each start, and left once the processes that were running then are added.
    private let seedingDone = DispatchGroup()
    private static let logger = Logger(subsystem: "com.swiftlydetecting.agent", category: "lineage")

    /// The events it's told of.
    static let events = [ES_EVENT_TYPE_NOTIFY_FORK, ES_EVENT_TYPE_NOTIFY_EXEC, ES_EVENT_TYPE_NOTIFY_EXIT]

    /// A monitor on Endpoint Security itself, whose table reads the system for the parents of a process it hasn't
    /// been told of.
    public convenience init() {
        let lineage = ProcessLineage { pid in
            RunningProcesses.process(pid, signature: false).map { ($0.program, $0.parent) }
        }
        self.init(lineage: lineage, factory: LiveEndpointSecurityClientFactory(),
                  notices: LaunchServicesLaunchNotices())
    }

    /// - Parameters:
    ///   - lineage: The table to keep.
    ///   - factory: Makes its client.
    ///   - clock: The time, in seconds on a clock that doesn't go back.
    ///   - running: Reads the processes running now.
    ///   - arguments: Reads an exec's arguments.
    ///   - notices: Launch Services' launch notices, heard while a capture session holds the monitor or a watched
    ///     tree follows Launched by parent. `nil` hears none.
    init(lineage: ProcessLineage, factory: any EndpointSecurityClientFactory,
         clock: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime },
         running: @escaping () -> [ProcessLineage.Running] = { RunningProcesses.read() },
         arguments: @escaping ProcessLineage.ArgumentReader = ProcessHelpers.parseExecArgs(execEvent:),
         notices: (any LaunchNoticeSource)? = nil) {
        self.lineage = lineage
        self.notices = notices
        self.factory = factory
        self.clock = clock
        self.running = running
        self.arguments = arguments
    }

    /// Is it being told of events? Asking never waits, even while a capture session starts or stops it.
    public var isRunning: Bool {
        told.withLock { $0 }
    }

    /// The table, while it's being told of events. `nil` otherwise, when what it holds says nothing of the
    /// processes running now.
    public var table: ProcessLineage? {
        isRunning ? lineage : nil
    }

    /// Hold it running for a capture session, starting it for the first.
    ///
    /// A session captures all the same when Endpoint Security refuses the client: its execs and forks then say
    /// nothing of their ancestors.
    ///
    /// - Parameter seeded: Called once the running processes are added, when this call started it.
    /// - Returns: `nil` when it's being told of events, else why Endpoint Security refused the client.
    @discardableResult
    public func acquire(seeded: (() -> Void)? = nil) -> NewClientResult? {
        lock.withLock {
            users += 1
            let refusal = start(seeded: seeded)
            listenForLaunches()
            return refusal
        }
    }

    /// Wait until the processes that were running when it started are in the table.
    ///
    /// - Parameter timeout: How long to wait at most.
    /// - Returns: Whether they're in. `true` for a monitor that never started.
    @discardableResult
    public func waitUntilSeeded(timeout: DispatchTimeInterval) -> Bool {
        seedingDone.wait(timeout: .now() + timeout) == .success
    }

    /// Let it go for a capture session that stopped, stopping it after the last.
    public func release() {
        lock.withLock {
            users = max(users - 1, 0)
            if users == 0 { stop() }
            listenForLaunches()
        }
    }

    /// Tell a stream's process tree of each fork, exec and exit from now on. Call before its session's lanes take
    /// messages.
    ///
    /// - Parameter tree: The tree.
    func watch(_ tree: ProcessTree) {
        lock.withLock {
            trees.withLock { $0.append(tree) }
            listenForLaunches()
        }
    }

    /// Stop telling a process tree. A message already being handled may still reach it.
    ///
    /// - Parameter tree: The tree.
    func unwatch(_ tree: ProcessTree) {
        lock.withLock {
            trees.withLock { $0.removeAll { $0 === tree } }
            listenForLaunches()
        }
    }

    /// Hear Launch Services' launch notices while a capture session holds the monitor with its client made, or a
    /// watched tree follows Launched by parent, and only then. Each notice tells the table, then every watched tree, on the clock the
    /// client's messages use. Only the table's and the trees' own locks are taken there.
    ///
    /// Call under the lock. It decides there, and calls Launch Services later on its own queue, so a slow
    /// `launchservicesd` never holds up a capture session's acquire or release.
    private func listenForLaunches() {
        guard let notices else { return }
        let wanted = users > 0 && client != nil || trees.withLock { $0.contains(where: \.followsLaunchedByParent) }
        guard wanted != listening else { return }
        listening = wanted
        guard wanted else {
            noticeCalls.async { notices.stop() }
            return
        }
        let lineage = lineage, trees = trees, clock = clock
        noticeCalls.async {
            _ = notices.start { notice in
                let now = clock()
                if let asn = notice.asn { lineage.noteLaunch(asn: asn, launcher: notice.launcher, at: now) }
                trees.withLock { $0 }.forEach { $0.note(appLaunch: notice.app, launcher: notice.launcher, at: now) }
            }
        }
    }

    /// Wait until Launch Services' notices are started or stopped as last decided.
    func waitForLaunchNotices() {
        noticeCalls.sync {}
    }

    /// Start: make the client, subscribe, then add the processes already running. Does nothing once started. Call
    /// under the lock.
    ///
    /// - Parameter seeded: Called once the running processes are added, on a queue of the monitor's own.
    /// - Returns: `nil` once it's told of events, else why Endpoint Security refused.
    @discardableResult
    private func start(seeded: (() -> Void)? = nil) -> NewClientResult? {
        guard client == nil else { return nil }
        let lineage = lineage, clock = clock, arguments = arguments, trees = trees
        let made: any EndpointSecurityClient
        do {
            made = try factory.makeClient { message in
                let now = clock()
                lineage.note(message, at: now, arguments: arguments)
                let watched = trees.withLock { $0 }
                if !watched.isEmpty { ProcessTree.note(message, to: watched, at: now) }
            }
        } catch let refusal as ClientRefusal {
            Self.logger.error("No lineage client: \(String(describing: refusal.result), privacy: .public)")
            return refusal.result
        } catch {
            Self.logger.error("No lineage client: \(String(describing: error), privacy: .public)")
            return .internalSubsystem
        }
        _ = made.muteProcess(audit_token_t.currentProcess)
        guard made.subscribe(Self.events) else {
            made.delete()
            Self.logger.error("The lineage client couldn't subscribe.")
            return .internalSubsystem
        }
        client = made
        told.withLock { $0 = true }
        let running = running, done = seedingDone
        done.enter()
        seeding.async {
            let began = DispatchTime.now().uptimeNanoseconds
            let processes = running()
            lineage.seed(processes)
            let took = (DispatchTime.now().uptimeNanoseconds - began) / 1_000_000
            Self.logger.log("Lineage started with \(processes.count) running processes in \(took) ms.")
            seeded?()
            done.leave()
        }
        return nil
    }

    /// Stop being told of events, and empty the table: what it held goes stale at once. Call under the lock.
    private func stop() {
        told.withLock { $0 = false }
        _ = client?.unsubscribeAll()
        client?.delete()
        if client != nil {
            let discoveries = lineage.discoveries
            let waits = lineage.waits
            Self.logger.log("""
                Lineage stopped with \(self.lineage.count) programs. \(discoveries.read) lookups read a process's \
                parents from the system. \(waits.count) of them waited to be told of one that was gone, \
                \(Int(waits.longest * 1_000_000)) microseconds at most, and \(discoveries.unanswered) never were.
                """)
        }
        client = nil
        lineage.removeAll()
    }
}
