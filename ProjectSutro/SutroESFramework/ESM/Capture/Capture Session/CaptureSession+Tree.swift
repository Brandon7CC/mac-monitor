//
//  CaptureSession+Tree.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation
import OSLog


// MARK: - Process tree
extension CaptureSession {
    /// Hold the lineage monitor running for a session, and have it tell the session's tree.
    ///
    /// - Parameters:
    ///   - monitor: The lineage monitor, or `nil` for none.
    ///   - tree: The session's process tree, or `nil` for none.
    ///   - label: Names the session in the log.
    /// - Returns: The lineage table, or `nil` when lineage isn't tracked.
    /// - Throws: ``CaptureStartError/lineageRefused`` for a session with a tree and no lineage client. The monitor is
    ///   let go by then.
    static func holdLineage(_ monitor: LineageMonitor?, for tree: ProcessTree?,
                            label: String) throws -> ProcessLineage? {
        let ancestry = monitor.flatMap { $0.acquire() == nil ? $0.lineage : nil }
        guard let tree else { return ancestry }
        guard let monitor, ancestry != nil else {
            monitor?.release()
            logger.error("\(label, privacy: .public): no lineage client, so its process tree can't be followed.")
            throw CaptureStartError.lineageRefused
        }
        monitor.watch(tree)
        return ancestry
    }

    /// Let the lineage monitor go for a session that stopped or couldn't start, once it no longer tells the
    /// session's tree.
    ///
    /// - Parameters:
    ///   - monitor: The lineage monitor, or `nil` for none.
    ///   - tree: The session's process tree, or `nil` for none.
    static func releaseLineage(_ monitor: LineageMonitor?, for tree: ProcessTree?) {
        if let tree { monitor?.unwatch(tree) }
        monitor?.release()
    }
}
