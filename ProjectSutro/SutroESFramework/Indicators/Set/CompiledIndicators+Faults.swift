//
//  CompiledIndicators+Faults.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation
import EndpointSecurity
import OSLog


// MARK: - Faults
/// Events past a limit: one that matched more indicators than its record lists, and one whose scan budget ran out.
/// Each lane counts them and logs its first as a fault.
extension CompiledIndicators {
    /// Count an event that matched more than ``hitLimit`` indicators, and log the lane's first as a fault.
    ///
    /// - Parameters:
    ///   - message: The event.
    ///   - values: The lane's values, which count it.
    func noteCapped(_ message: borrowing Message, values: inout MessageValueCache) {
        values.cappedEvents += 1
        guard values.cappedEvents == 1 else { return }
        let name = message.es_event_type
        Self.logger.fault("""
            An event matched more than \(Self.hitLimit) indicators: its record lists the first \
            \(Self.hitLimit). Event type: \(name, privacy: .public)
            """)
    }

    /// Count an event whose scan budget ran out somewhere, and log the lane's first as a fault: its type, the pools
    /// refused and the units spent, never its content.
    ///
    /// - Parameters:
    ///   - message: The event.
    ///   - values: The lane's values, which count it.
    func noteExhausted(_ message: borrowing Message, values: inout MessageValueCache) {
        values.scanExhaustedEvents += 1
        guard values.scanExhaustedEvents == 1 else { return }
        let name = message.es_event_type, pools = ScanPool.names(values.scan.refusedPools)
        let spent = values.scan.spent
        Self.logger.fault("""
            An event's indicator scan budget ran out: some indicators were left undetermined. Event type: \
            \(name, privacy: .public), pools refused: \(pools, privacy: .public), units spent: \
            \(spent, privacy: .public) of \(ScanBudget.eventLimit, privacy: .public)
            """)
    }
}
