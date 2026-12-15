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
/// start time, so they match a member by pid, live or lingering. A lane judges a process at its first event, and a
/// later image of one it left out at that image's first event (``admits(_:)``). The lineage client's forks, execs and
/// exits only add members (``note(_:to:at:)``).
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
        /// The pid version of the image a lane left it out at. An exec can start a program's tree, so a lane judges a
        /// later image again.
        var image: Int32 = 0

        /// Did a lane leave out an image before this one? An exec came between.
        ///
        /// - Parameter image: An event's image's pid version. Each fork and exec takes the next one from one counter,
        ///   so a later image's is greater, read across the counter's wrap.
        /// - Returns: Whether it's a lane's "no" on an earlier image.
        func judgedOut(before image: Int32) -> Bool {
            !inTree && !walked && image &- self.image > 0
        }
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
        let image = audit_token_to_pidversion(process.audit_token)
        var known = state.withLock { $0.known(identity, image: image, at: time) }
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
    /// 2. A new launch of a program whose launches start trees (``newLaunch(_:_:at:)``). An exec's new image joins from
    ///    this event on, and its exec moves the join back. A subshell of a new copy joins for its whole life.
    /// 3. A member among its live parents, walked only when its parent is unknown too.
    ///
    /// A walk that can't decide leaves the process out as a lane's own no, so its later events read nothing, and the
    /// lineage client can still add it. A process deeper than ``walkLimit`` in a chain older than the stream stays out.
    /// A lane's no stands for the image it judged.
    ///
    /// - Parameters:
    ///   - process: The process.
    ///   - identity: Its identity.
    ///   - time: The event's `mach_time`.
    /// - Returns: Whether it's in the tree.
    private func judge(_ process: es_process_t, _ identity: Identity, at time: UInt64) -> Bool {
        let rooted = newLaunch(process, identity, at: time)
        let parents = Parents(process), launchedBy = followsLaunchedByParent
        let image = audit_token_to_pidversion(process.audit_token)
        let decided: Bool? = state.withLock { state in
            if state.vouches(for: parents, started: identity.started, at: time, launchedBy: launchedBy) {
                state.write(identity, inTree: true)
                return true
            }
            if let rooted {
                state.write(identity, inTree: true, joinedAt: rooted)
                return true
            }
            guard parents.parent <= ProcessKey.launchd || state.entries[parents.parent] != nil else { return nil }
            state.write(identity, inTree: false, image: image)
            return false
        }
        if let decided { return decided }
        let inTree = walk(from: parents.parent) ?? false
        state.withLock { $0.write(identity, inTree: inTree, image: image) }
        return inTree
    }

    /// Is a process a new launch of a program whose launches start trees, and from when? It runs one and started after
    /// the stream began. A fork of a copy that ran before runs that copy's image until it execs. So unless its parent
    /// is known not to run a program, it's a new launch only when its own image came from an exec, or its parent is a
    /// new copy: started after the stream began, its image from an exec. An old shell's fork for each command it runs
    /// stays out, and so does the command. A new copy it launches, and that copy's subshells, join before the copy's
    /// exec is heard, but for the limit below.
    ///
    /// The parent's program is read live. It's known only when the parent token names the process it was forked from,
    /// at an image no later than its own, and that image still runs. A job a subshell started, judged after the
    /// subshell exited, was adopted by launchd or exec'd its last command, isn't taken for a new launch.
    ///
    /// An image came from an exec when a lane left out an earlier image of its process, or when the live process still
    /// runs it and has exec'd. A new copy first judged after it exec'd again or exited, as `zsh -c` can when it runs
    /// its last command in place, can't be told from an old shell's fork judged after it exec'd a command. It's out
    /// until its exec is heard, so a lane drops its events before that.
    ///
    /// - Parameters:
    ///   - process: The process.
    ///   - identity: Its identity.
    ///   - time: The event's `mach_time`.
    /// - Returns: The `mach_time` it joins at, or `nil` when it's not a new launch. An image from an exec joins at the
    ///   event, and its exec moves the join back. A subshell of a new copy runs that copy's image, so it joins at 0.
    private func newLaunch(_ process: es_process_t, _ identity: Identity, at time: UInt64) -> UInt64? {
        guard identity.started >= began, programs.matches(process.executable.pointee.path) else { return nil }
        let parent = process.parent_audit_token
        let forkedFrom = audit_token_to_pid(parent) == process.original_ppid
            && audit_token_to_pidversion(parent) &- audit_token_to_pidversion(process.audit_token) <= 0
        let parentRuns = forkedFrom ? reads.path(parent).map(programs.matches) : nil
        if parentRuns == false || execd(process.audit_token, started: identity.started) { return time }
        guard parentRuns == true, let started = reads.bsd(audit_token_to_pid(parent))?.started,
              started >= began else { return nil }
        return execd(parent, started: started) ? 0 : nil
    }

    /// Did the image an audit token names come from an exec? Either a lane left out an earlier image of its process,
    /// or the live process still runs it and has exec'd.
    ///
    /// - Parameters:
    ///   - token: The process's audit token.
    ///   - started: The process's start time.
    /// - Returns: Whether its image came from an exec.
    private func execd(_ token: audit_token_t, started: UInt64) -> Bool {
        let pid = audit_token_to_pid(token), image = audit_token_to_pidversion(token)
        let judgedOut = state.withLock { state in
            state.entries[pid].map { $0.started == started && $0.judgedOut(before: image) } ?? false
        }
        return judgedOut || reads.execd(token)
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
