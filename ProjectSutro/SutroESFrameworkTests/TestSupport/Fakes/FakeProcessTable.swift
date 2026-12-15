//
//  FakeProcessTable.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation
import EndpointSecurity
@testable import SutroESFramework


// MARK: - A scripted process table
/// What a ``ProcessTree`` reads from the system, scripted: the live processes' parents, start times and executables,
/// and which images came from an exec. It counts the processes read for their parents.
final class FakeProcessTable {
    /// The live processes: each pid's parent and start time.
    var processes: [pid_t: (parent: pid_t, started: UInt64)] = [:]
    /// The live processes' executables, by pid, launchd's from the start.
    var paths: [pid_t: String] = [1: "/sbin/launchd"]
    /// The pid version of each pid's image, when that image came from an exec.
    var execs: [pid_t: UInt32] = [:]
    /// How many processes were read.
    private(set) var reads = 0

    /// The reads a tree makes of this table.
    var treeReads: ProcessTree.Reads {
        ProcessTree.Reads(bsd: { [unowned self] pid in
            reads += 1
            return processes[pid]
        }, path: { [unowned self] token in
            paths[pid_t(bitPattern: token.val.5)]
        }, execd: { [unowned self] token in
            execs[pid_t(bitPattern: token.val.5)] == token.val.7
        })
    }

    /// A tree that reads this table.
    ///
    /// - Parameters:
    ///   - roots: The processes whose trees it follows.
    ///   - programs: The programs whose new launches start trees.
    ///   - parentage: Which parents it follows.
    ///   - began: When the stream began, in microseconds since 1970.
    /// - Returns: The tree.
    func tree(roots: [TreeProcess], programs: [String] = [], parentage: ProcessTree.Parentage = .launchedByParent,
              began: UInt64 = 1_000_000_000) -> ProcessTree {
        ProcessTree(roots: roots.map(\.identity), programs: programs, parentage: parentage, began: began,
                    reads: treeReads)
    }
}
