//
//  StreamSession+Tree.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - Process tree
extension StreamSession {
    /// The process tree a stream follows, each root resolved to the process running with its pid.
    ///
    /// - Parameters:
    ///   - plan: The validated request.
    ///   - reads: What the tree reads from the system.
    /// - Returns: The tree, or `nil` for a stream of every process.
    /// - Throws: ``XPCRequestError/invalid(_:)`` for a root that isn't running.
    static func tree(for plan: StreamPlan, reads: ProcessTree.Reads) throws(XPCRequestError) -> ProcessTree? {
        guard let requested = plan.tree, let parentage = requested.followed else { return nil }
        var roots: [ProcessTree.Identity] = []
        for pid in requested.pids {
            guard let running = reads.bsd(pid) else { throw .invalid("No process \(pid) is running.") }
            roots.append(ProcessTree.Identity(pid: pid, started: running.started))
        }
        return ProcessTree(roots: roots, programs: requested.programs, parentage: parentage, reads: reads)
    }

    /// What a capture session's tree left out, for the log when its stream closes.
    ///
    /// - Parameter capture: The capture session.
    /// - Returns: A sentence that starts with a space, or nothing for a session without a tree.
    static func treeNote(of capture: CaptureSession?) -> String {
        guard let capture, capture.tree != nil else { return "" }
        return " Its process tree left out \(capture.outsideTreeMessages) messages and flows."
    }
}
