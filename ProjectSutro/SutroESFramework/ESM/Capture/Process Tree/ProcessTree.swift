//
//  ProcessTree.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation
import EndpointSecurity
import os


// MARK: - Process tree
/// The processes a `macmonitor stream --tree` follows: its roots and everything they launch (Security Extension
/// context), shared by a stream's capture lanes, its network lane and the lineage client.
///
/// A process is its pid and its `es_process_t.start_time`. Parents, responsible processes and launchers carry no
/// start time, so they match a member by pid, live or lingering. A lane judges a process at its first event
/// (``admits(_:)``), and the lineage client's forks, execs and exits only add members (``note(_:to:at:)``).
///
/// **Threading:** thread-safe. Its lock is a leaf: nothing is read from the system or called while it's held.
final class ProcessTree: @unchecked Sendable {
    /// Which parents a tree follows.
    enum Parentage: String, Sendable {
        /// "Launched by parent": the Unix parent, the parent launchd adopted a process from, an XPC service's
        /// responsible process, and the app that asked Launch Services to open an app.
        case launchedByParent = "launched_by_parent"
        /// The Unix parent and the parent launchd adopted a process from.
        case fork
    }

    /// One process: its pid and the time of the fork that created it.
    struct Identity: Hashable, Sendable {
        /// The pid.
        let pid: Int32
        /// The start time, in microseconds since 1970.
        let started: UInt64
    }

    /// What a tree knows of one process.
    struct Entry: Sendable {
        /// Its start time, which tells it apart from another process with the same pid.
        var started: UInt64
        /// Is it in the tree?
        var inTree: Bool
        /// The `mach_time` it joined at, or 0 for its whole life: a program's exec that started a tree leaves the old
        /// image's late events out.
        var joinedAt: UInt64 = 0
        /// Did the lineage client hear it exit?
        var exited = false
        /// Was its verdict reached only by walking live parents, as for a flow or an ancestor? A walk reads no
        /// responsible process and no launch, so a lane judges a walked "no" again by the process's own fields.
        var walked = false
    }

    /// How many live parents a walk reads at most.
    static let walkLimit = 32

    /// Which parents it follows.
    let parentage: Parentage
    /// The programs whose new launches start trees.
    let programs: ProgramSet
    /// When the stream began, in microseconds since 1970. A program's copy started before it isn't a new launch.
    let began: UInt64
    /// What it reads from the system.
    let reads: Reads
    let state: OSAllocatedUnfairLock<State>

    /// - Parameters:
    ///   - roots: The processes whose trees it follows.
    ///   - programs: The names or paths of programs whose new launches start trees. A value with a `/` is a path.
    ///   - parentage: Which parents it follows.
    ///   - began: When the stream began, in microseconds since 1970.
    ///   - reads: What it reads from the system.
    init(roots: [Identity], programs: [String] = [], parentage: Parentage,
         began: UInt64 = UInt64(Date().timeIntervalSince1970 * 1_000_000), reads: Reads = .live) {
        var state = State()
        roots.forEach { state.write($0, inTree: true) }
        self.state = OSAllocatedUnfairLock(initialState: state)
        self.programs = ProgramSet(programs)
        self.parentage = parentage
        self.began = began
        self.reads = reads
    }

    /// Does it follow Launched by parent?
    var followsLaunchedByParent: Bool { parentage == .launchedByParent }

    /// Is an event's process in the tree? A capture lane asks before it builds anything.
    ///
    /// A member's fork writes its child in. An exec of a program whose launches start trees writes its target in from
    /// the exec on.
    ///
    /// - Parameter message: The event. Only valid during the call.
    /// - Returns: Whether the event's process is in the tree, or the exec's target joined it.
    func admits(_ message: UnsafePointer<es_message_t>) -> Bool {
        let process = message.pointee.process.pointee
        let identity = Identity(process), time = message.pointee.mach_time
        var known = state.withLock { $0.known(identity, at: time) }
        if known == nil { known = judge(process, identity, at: time) }
        switch message.pointee.event_type {
        case ES_EVENT_TYPE_NOTIFY_FORK where known == true:
            let child = Identity(message.pointee.event.fork.child.pointee)
            state.withLock { $0.write(child, inTree: true) }
        case ES_EVENT_TYPE_NOTIFY_EXEC where known == false:
            let exec = message.pointee.event.exec
            guard programs.matches(exec, version: message.pointee.version) else { break }
            state.withLock { $0.write(identity, inTree: true, joinedAt: time) }
            return true
        default:
            break
        }
        return known == true
    }

    /// Is a network flow's process in the tree? Only its pid is known: it matches a member, live or lingering, and an
    /// unknown pid is walked while its process is alive. A walk's verdict answers the pid's later flows, and a lane
    /// still judges the process by its own fields.
    ///
    /// - Parameter pid: The flow's process's pid.
    /// - Returns: Whether it's in the tree.
    func admits(flowPID pid: pid_t) -> Bool {
        if let inTree = state.withLock({ $0.entries[pid]?.inTree }) { return inTree }
        return walk(from: pid, keepingFirst: true) ?? false
    }

    /// Judge a process the tree doesn't know yet, and remember the verdict. Any yes wins:
    /// 1. A member parent, responsible process (Launched by parent only) or parent launchd adopted it from.
    /// 2. A program whose launches start trees, started after the stream began. The image may be an exec's new one,
    ///    so it joins from this event on, and its exec moves the join back.
    /// 3. A member among its live parents, walked only when its parent is unknown too.
    ///
    /// A walk that can't decide leaves the process out as a lane's own no, so its later events read nothing, and the
    /// lineage client can still add it. A process deeper than ``walkLimit`` in a chain older than the stream stays out.
    ///
    /// - Parameters:
    ///   - process: The process.
    ///   - identity: Its identity.
    ///   - time: The event's `mach_time`.
    /// - Returns: Whether it's in the tree.
    private func judge(_ process: es_process_t, _ identity: Identity, at time: UInt64) -> Bool {
        let rooted = identity.started >= began && programs.matches(process.executable.pointee.path)
        let parents = Parents(process), launchedBy = followsLaunchedByParent
        let decided: Bool? = state.withLock { state in
            if state.vouches(for: parents, started: identity.started, at: time, launchedBy: launchedBy) {
                state.write(identity, inTree: true)
                return true
            }
            if rooted {
                state.write(identity, inTree: true, joinedAt: time)
                return true
            }
            guard parents.parent <= ProcessKey.launchd || state.entries[parents.parent] != nil else { return nil }
            state.write(identity, inTree: false)
            return false
        }
        if let decided { return decided }
        let inTree = walk(from: parents.parent) ?? false
        state.withLock { $0.write(identity, inTree: inTree) }
        return inTree
    }

    /// Walk up live parents from a process, nearest first, until one whose parent has an entry decides or launchd is
    /// reached. Each process walked is remembered with the verdict, so a chain is walked once. A read that fails, or
    /// ``walkLimit`` reads, decide nothing, and no process walked is remembered but the first, when asked. Nothing is
    /// held while it reads.
    ///
    /// - Parameters:
    ///   - first: The pid to start from.
    ///   - keepingFirst: Remember the first process as out when the walk can't decide, so a flow's process isn't
    ///     walked again for each of its flows. A lane still judges it.
    /// - Returns: Whether it's in the tree, or `nil` when the walk couldn't decide.
    private func walk(from first: pid_t, keepingFirst: Bool = false) -> Bool? {
        var walked: [Identity] = [], pid = first, verdict: Bool?
        while verdict == nil, pid > ProcessKey.launchd, walked.count < Self.walkLimit, let read = reads.bsd(pid) {
            walked.append(Identity(pid: pid, started: read.started))
            verdict = state.withLock { $0.entries[read.parent]?.inTree }
            pid = read.parent
        }
        if verdict == nil, pid <= ProcessKey.launchd { verdict = false }
        guard let verdict else {
            if keepingFirst, let process = walked.first {
                state.withLock { $0.write(process, inTree: false, walked: true) }
            }
            return nil
        }
        state.withLock { [walked] state in walked.forEach { state.write($0, inTree: verdict, walked: true) } }
        return verdict
    }
}


// MARK: - Identities
extension ProcessTree.Identity {
    /// - Parameter process: A process, as Endpoint Security gives it.
    init(_ process: es_process_t) {
        let start = process.start_time
        self.init(pid: audit_token_to_pid(process.audit_token),
                  started: UInt64(max(start.tv_sec, 0)) * 1_000_000 + UInt64(max(start.tv_usec, 0)))
    }
}


extension ProcessTree {
    /// The pids of a process's parents, as its own fields name them.
    struct Parents: Sendable {
        /// The process's pid.
        let pid: Int32
        /// The Unix parent: `parent_audit_token`, or `ppid` without one.
        let parent: Int32
        /// The responsible process.
        let responsible: Int32
        /// The parent launchd adopted it from, or its Unix parent.
        let original: Int32

        /// - Parameter process: The process.
        init(_ process: es_process_t) {
            let parent = audit_token_to_pid(process.parent_audit_token)
            pid = audit_token_to_pid(process.audit_token)
            self.parent = parent > 0 ? parent : process.ppid
            responsible = audit_token_to_pid(process.responsible_audit_token)
            original = process.original_ppid
        }
    }
}


// MARK: - State
extension ProcessTree {
    /// What a tree knows, behind its lock.
    struct State: Sendable {
        /// What it knows of each pid's latest process it judged.
        var entries: [Int32: Entry] = [:]
        /// The exits the lineage client heard, oldest first from ``goneHead`` on, to forget once they linger out.
        var gone: [(identity: Identity, at: TimeInterval)] = []
        var goneHead = 0
        /// The apps Launch Services' notices say a process asked it to open, by the app's pid, with the launcher's pid
        /// and when: joinable while the launcher is or becomes a member, until they linger out.
        var pending: [Int32: (launcher: Int32, at: TimeInterval)] = [:]

        /// Is a process known?
        ///
        /// - Parameters:
        ///   - identity: The process.
        ///   - time: An event's `mach_time`.
        /// - Returns: Whether that event is in the tree, or `nil` when the process isn't known.
        func known(_ identity: Identity, at time: UInt64) -> Bool? {
            guard let entry = entries[identity.pid], entry.started == identity.started, entry.inTree || !entry.walked
            else { return nil }
            return entry.inTree && time >= entry.joinedAt
        }

        /// Is a pid's process a member, live or lingering? For a pid without a start time.
        ///
        /// - Parameters:
        ///   - pid: The pid.
        ///   - started: The start time of the process it would vouch for. A member that started later reused the pid
        ///     of the process that was there then.
        ///   - time: The `mach_time` of the event it would vouch for. A member that joined later doesn't.
        /// - Returns: Whether it's in the tree.
        func isMember(_ pid: Int32, startedBy started: UInt64 = .max, at time: UInt64 = .max) -> Bool {
            guard pid > ProcessKey.launchd, let entry = entries[pid], entry.inTree else { return false }
            return entry.started <= started && entry.joinedAt <= time
        }

        /// Do a process's own fields put it in the tree? Its Unix parent, or the parent launchd adopted it from, is a
        /// member. When the tree follows Launched by parent, its responsible process too, or a launchd child whose
        /// launcher is a member, as a launch notice named it.
        ///
        /// `original_ppid` never changes, so a days-old process can name a pid a new member has now. A member that
        /// started after the process doesn't vouch for it. For a responsible pid this covers the process itself, not
        /// processes it forks after the pid is reused.
        ///
        /// - Parameters:
        ///   - parents: The process's parents.
        ///   - started: The process's start time.
        ///   - time: The event's `mach_time`.
        ///   - launchedBy: Does the tree follow Launched by parent?
        /// - Returns: Whether it's in.
        func vouches(for parents: Parents, started: UInt64, at time: UInt64, launchedBy: Bool) -> Bool {
            if isMember(parents.parent, at: time) || isMember(parents.original, startedBy: started, at: time) {
                return true
            }
            guard launchedBy else { return false }
            if parents.responsible != parents.pid, isMember(parents.responsible, startedBy: started, at: time) {
                return true
            }
            guard parents.parent <= ProcessKey.launchd, let launch = pending[parents.pid] else { return false }
            return isMember(launch.launcher, startedBy: started)
        }

        /// Write a verdict on a process. A yes always stands, and a no never replaces one. A lane's no settles a
        /// walked one. A process with another start time than the pid's entry is another process, and replaces it. A
        /// new member's pending app launches join with it.
        ///
        /// - Parameters:
        ///   - identity: The process.
        ///   - inTree: Is it in?
        ///   - joinedAt: The `mach_time` it joined at, or 0 for its whole life.
        ///   - walked: Was the verdict reached only by walking live parents?
        mutating func write(_ identity: Identity, inTree: Bool, joinedAt: UInt64 = 0, walked: Bool = false) {
            if inTree, !pending.isEmpty { joinApps(launchedBy: identity) }
            guard var entry = entries[identity.pid], entry.started == identity.started else {
                entries[identity.pid] = Entry(started: identity.started, inTree: inTree, joinedAt: joinedAt,
                                              walked: walked)
                return
            }
            guard inTree else {
                if !walked, entry.walked { entries[identity.pid]?.walked = false }
                return
            }
            entry.joinedAt = entry.inTree ? min(entry.joinedAt, joinedAt) : joinedAt
            entry.inTree = true
            entries[identity.pid] = entry
        }

        /// Join the apps a new member asked Launch Services to open before it joined, whose entries say they're out.
        /// An app with no entry yet joins when it's judged. An app is pending no more once it joins.
        ///
        /// - Parameter launcher: The new member.
        private mutating func joinApps(launchedBy launcher: Identity) {
            pending[launcher.pid] = nil
            for (app, launch) in pending where launch.launcher == launcher.pid {
                guard var entry = entries[app], !entry.inTree, !entry.exited, entry.started >= launcher.started
                else { continue }
                (entry.inTree, entry.joinedAt) = (true, 0)
                entries[app] = entry
            }
        }
    }
}
