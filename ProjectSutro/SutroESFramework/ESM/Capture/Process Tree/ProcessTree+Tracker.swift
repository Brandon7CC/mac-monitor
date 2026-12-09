//
//  ProcessTree+Tracker.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation
import EndpointSecurity


// MARK: - The lineage client's messages
extension ProcessTree {
    /// Tell trees of one of the lineage client's messages: a fork, an exec or an exit. Any message forgets the
    /// processes that lingered out.
    ///
    /// - Parameters:
    ///   - message: The message. Only valid during the call.
    ///   - trees: The streams' trees.
    ///   - now: The time, in seconds on a clock that doesn't go back.
    static func note(_ message: UnsafePointer<es_message_t>, to trees: [ProcessTree], at now: TimeInterval) {
        for tree in trees { tree.note(message, at: now) }
    }

    /// Take in one of the lineage client's messages. It only adds members:
    /// - A fork adds the child its own fields vouch for.
    /// - An exec adds the target its own fields or a launch notice vouch for, or a program whose launches start trees
    ///   from the exec on.
    /// - An exit lets the process linger, then forgets it.
    ///
    /// - Parameters:
    ///   - message: The message.
    ///   - now: The time, in seconds.
    private func note(_ message: UnsafePointer<es_message_t>, at now: TimeInterval) {
        switch message.pointee.event_type {
        case ES_EVENT_TYPE_NOTIFY_FORK:
            let child = message.pointee.event.fork.child.pointee
            let identity = Identity(child), parents = Parents(child), launchedBy = followsLaunchedByParent
            let time = message.pointee.mach_time
            state.withLock { state in
                if state.vouches(for: parents, started: identity.started, at: time, launchedBy: launchedBy) {
                    state.write(identity, inTree: true)
                }
                state.prune(at: now)
            }
        case ES_EVENT_TYPE_NOTIFY_EXEC:
            noteExec(message, at: now)
        case ES_EVENT_TYPE_NOTIFY_EXIT:
            let identity = Identity(message.pointee.process.pointee)
            state.withLock { state in
                state.exited(identity, at: now)
                state.prune(at: now)
            }
        default:
            state.withLock { $0.prune(at: now) }
        }
    }

    /// Take in an exec. Its target joins when its own fields or a launch notice vouch for it. A program whose
    /// launches start trees joins from the exec on.
    ///
    /// - Parameters:
    ///   - message: The exec.
    ///   - now: The time, in seconds.
    private func noteExec(_ message: UnsafePointer<es_message_t>, at now: TimeInterval) {
        let target = message.pointee.event.exec.target.pointee, time = message.pointee.mach_time
        let identity = Identity(target), parents = Parents(target), launchedBy = followsLaunchedByParent
        let rooted = programs.matches(message.pointee.event.exec, version: message.pointee.version)
        state.withLock { state in
            if state.vouches(for: parents, started: identity.started, at: time, launchedBy: launchedBy) {
                state.write(identity, inTree: true)
            } else if rooted {
                state.write(identity, inTree: true, joinedAt: time)
            }
            state.prune(at: now)
        }
    }

    /// Tell the tree that Launch Services launched an app a process asked for, as its launch notice says. The app
    /// joins when the launcher is a member, live or lingering.
    ///
    /// The notice can come before the lineage client hears the app's exec, and before it hears the launcher's fork.
    /// So every notice is kept until it lingers out, whoever the launcher is. The launcher is checked when the app is
    /// judged, and again when the launcher joins.
    ///
    /// - Parameters:
    ///   - app: The app's pid.
    ///   - launcher: The launcher's pid.
    ///   - now: The time, in seconds on the clock the lineage client's messages are noted with.
    func note(appLaunch app: pid_t, launcher: pid_t, at now: TimeInterval) {
        guard followsLaunchedByParent, app > ProcessKey.launchd else { return }
        state.withLock { state in
            state.prune(at: now)
            state.pending[app] = (launcher, now)
            guard let entry = state.entries[app], !entry.exited, !entry.inTree,
                  state.isMember(launcher, startedBy: entry.started) else { return }
            state.write(Identity(pid: app, started: entry.started), inTree: true)
        }
    }
}


// MARK: - Exits
extension ProcessTree.State {
    /// Note a process's exit. Only the pid's entry for that process lingers: an exit of a process the tree never
    /// judged changes nothing.
    ///
    /// - Parameters:
    ///   - identity: The process.
    ///   - now: The time, in seconds.
    mutating func exited(_ identity: ProcessTree.Identity, at now: TimeInterval) {
        guard var entry = entries[identity.pid], entry.started == identity.started, !entry.exited else { return }
        entry.exited = true
        entries[identity.pid] = entry
        gone.append((identity, now))
    }

    /// Forget the processes that exited ``ProcessLineage/lingers`` ago, and the app launches as old.
    ///
    /// - Parameter now: The time, in seconds.
    mutating func prune(at now: TimeInterval) {
        while goneHead < gone.count, gone[goneHead].at + ProcessLineage.lingers <= now {
            let identity = gone[goneHead].identity
            if entries[identity.pid]?.started == identity.started { entries[identity.pid] = nil }
            goneHead += 1
        }
        if goneHead > 64, goneHead * 2 >= gone.count {
            gone.removeFirst(goneHead)
            goneHead = 0
        }
        for (pid, launch) in pending where launch.at + ProcessLineage.lingers <= now { pending[pid] = nil }
    }
}
