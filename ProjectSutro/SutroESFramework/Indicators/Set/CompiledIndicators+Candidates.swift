//
//  CompiledIndicators+Candidates.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation
import EndpointSecurity


// MARK: - Candidates
/// The rules the index picks for an event, and those the event matches. Tests check the index with them, and the
/// benchmarks count them.
extension CompiledIndicators {
    /// The rules of an event's type its set's index picks for it, by their position among the type's rules: every
    /// one it could match, which ``hits(for:values:)`` evaluates. Tests check them, and the benchmarks count them.
    ///
    /// - Parameters:
    ///   - message: The event.
    ///   - values: The lane's values.
    ///   - budget: The event's allowance (``ScanBudget/limit``) the index works within: none by default.
    /// - Returns: The positions, in order.
    func candidates(for message: borrowing Message, values: inout MessageValueCache, budget: Int = .max) -> [Int] {
        values.reset()
        values.recordPaths = recordPaths
        let limit = values.scan.limit
        values.scan.limit = budget
        defer {
            values.reset()
            values.scan.limit = limit
        }
        let type = Self.eventType(of: message)
        let count = candidates(forType: type)
        guard count > 0 else { return [] }
        var words = values.takeCandidates(index.words(forType: type))
        defer { values.returnCandidates(words) }
        index.candidates(forType: type, message, values: &values, into: &words)
        return (0..<count).filter { words[$0 >> 6] & 1 << UInt64($0 & 63) != 0 }
    }

    /// The rules of an event's type it matches, each evaluated whichever the index picks, by their position among the
    /// type's rules: what tests check the index's candidates against.
    ///
    /// - Parameters:
    ///   - message: The event.
    ///   - values: The lane's values.
    /// - Returns: The positions.
    func matchingPositions(for message: borrowing Message, values: inout MessageValueCache) -> Set<Int> {
        values.reset()
        values.recordPaths = recordPaths
        let limit = values.scan.limit
        values.scan.limit = .max
        defer {
            values.reset()
            values.scan.limit = limit
        }
        let type = Self.eventType(of: message)
        guard candidates(forType: type) > 0 else { return [] }
        let slots = frozen.slots(forType: type), view = frozen.view
        var matching = Set<Int>()
        for slot in slots
        where view.matches(root: frozen.root(of: frozen.rule(at: slot)), message, eventType: type, values: &values) {
            matching.insert(slot - slots.lowerBound)
        }
        return matching
    }
}
