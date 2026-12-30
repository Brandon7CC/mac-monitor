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
