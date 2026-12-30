//
//  ProcessTree+State.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/15/26.
//

import Foundation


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
        ///   - image: The pid version of the event's image.
        ///   - time: An event's `mach_time`.
        /// - Returns: Whether that event is in the tree, or `nil` when the process isn't known, or a lane left out only
        ///   an earlier image.
        func known(_ identity: Identity, image: Int32, at time: UInt64) -> Bool? {
            guard let entry = entries[identity.pid], entry.started == identity.started,
                  entry.inTree || !(entry.walked || entry.judgedOut(before: image)) else { return nil }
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
        /// walked one, and stands for the image it judged. A process with another start time than the pid's entry is
        /// another process, and replaces it. A new member's pending app launches join with it.
        ///
        /// - Parameters:
        ///   - identity: The process.
        ///   - inTree: Is it in?
        ///   - joinedAt: The `mach_time` it joined at, or 0 for its whole life.
        ///   - walked: Was the verdict reached only by walking live parents?
        ///   - image: The pid version of the image a lane judged.
        mutating func write(_ identity: Identity, inTree: Bool, joinedAt: UInt64 = 0, walked: Bool = false,
                            image: Int32 = 0) {
            if inTree, !pending.isEmpty { joinApps(launchedBy: identity) }
            guard var entry = entries[identity.pid], entry.started == identity.started else {
                entries[identity.pid] = Entry(started: identity.started, inTree: inTree, joinedAt: joinedAt,
                                              walked: walked, image: image)
                return
            }
            guard inTree else {
                guard !walked, !entry.inTree else { return }
                (entry.walked, entry.image) = (false, image)
                entries[identity.pid] = entry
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
