//
//  CompiledIndicators+Limits.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation
import EndpointSecurity


// MARK: - Within the set-wide limits
/// A saved set can compile past what the Security Extension runs in all (``IndicatorLimits/maxRulesPerType``,
/// ``IndicatorLimits/maxNodes``), as one a build that counted fewer rules saved can. Rather than set it aside, the
/// Security Extension withholds the indicators past the limit, the latest in the set's order first, and lists each as
/// a problem, so the set is kept and can be brought back under it.
extension CompiledIndicators {
    /// Compile a set within the set-wide limits: whole when it fits, and otherwise with as few of its latest
    /// indicators withheld as bring it under them. On the busiest event type, the indicators with its last rules are
    /// withheld until the rest fit, and past the nodes in all, the fewest of the set's last indicators that bring the
    /// rest under them, found by halving.
    ///
    /// - Parameters:
    ///   - indicators: The indicators, in order.
    ///   - defaults: Those Mac Monitor ships, by identity.
    ///   - pack: The indicator pack those are, or 0 for a build's own.
    ///   - collections: The collections their predicates can name.
    ///   - previous: A set whose compiled predicates to reuse.
    /// - Returns: The set, and the first limit the whole set was past, or `nil` when it fit.
    static func withinLimits(_ indicators: [Indicator], defaults: [UUID: Indicator] = shippedDefaults, pack: Int = 0,
                             collections: IndicatorCollections, reusing previous: CompiledIndicators? = nil)
        -> (set: CompiledIndicators, limit: IndicatorFileError?) {
        /// - Parameters:
        ///   - withheld: The indicators to withhold, with why.
        ///   - reused: The set to reuse.
        /// - Returns: The set compiled without them.
        func compile(withholding withheld: [UUID: SensorProblem], reusing reused: CompiledIndicators?)
            -> CompiledIndicators {
            CompiledIndicators(indicators, defaults: defaults, pack: pack, collections: collections, reusing: reused,
                               withholding: withheld)
        }
        var set = compile(withholding: [:], reusing: previous)
        let limit: IndicatorFileError
        do throws(IndicatorFileError) {
            try IndicatorFile.validate(set)
            return (set, nil)
        } catch {
            limit = error
        }
        var withheld: [UUID: SensorProblem] = [:]
        while let more = set.pastRules() ?? set.pastNodes(of: indicators, withheld: withheld, compile: {
            compile(withholding: $0, reusing: set)
        }) {
            withheld.merge(more) { first, _ in first }
            set = compile(withholding: withheld, reusing: set)
        }
        return (set, limit)
    }

    /// The indicators with the last rules on the busiest event type, enough of them to bring it under
    /// ``IndicatorLimits/maxRulesPerType``. Each withheld one takes all its rules there with it, so it may be more
    /// than enough, never fewer.
    ///
    /// - Returns: The indicators, with why, or `nil` when no type is past the limit.
    private func pastRules() -> [UUID: SensorProblem]? {
        guard let busiest = busiestType(), busiest.rules > IndicatorLimits.maxRulesPerType else { return nil }
        let type = eventTypeToString(from: es_event_type_t(rawValue: UInt32(busiest.type)))
        let problem = SensorProblem.unreadable("""
            The Security Extension runs \(IndicatorLimits.maxRulesPerType) indicators on one event type at most, and \
            this one is past them on \(type). Remove another to run it.
            """)
        let excess = busiest.rules - IndicatorLimits.maxRulesPerType
        let slots = frozen.slots(forType: busiest.type).reversed().prefix(excess)
        return Dictionary(slots.map { (ruleHits[frozen.rule(at: $0)].id, problem) }) { first, _ in first }
    }

    /// The fewest of the set's last indicators, not yet withheld, whose withholding brings it under
    /// ``IndicatorLimits/maxNodes``. Withholding more never adds a program, so the count is found by halving.
    ///
    /// - Parameters:
    ///   - indicators: The indicators, in order.
    ///   - withheld: Those already withheld.
    ///   - compile: Compiles the set withholding the indicators it's given.
    /// - Returns: The indicators, with why, or `nil` when the set is under the limit, or none is left to withhold.
    private func pastNodes(of indicators: [Indicator], withheld: [UUID: SensorProblem],
                           compile: ([UUID: SensorProblem]) -> CompiledIndicators) -> [UUID: SensorProblem]? {
        let candidates = indicators.map(\.id).filter { withheld[$0] == nil }
        guard nodeCount > IndicatorLimits.maxNodes, !candidates.isEmpty else { return nil }
        let problem = SensorProblem.unreadable("""
            The Security Extension runs \(IndicatorLimits.maxNodes) parts in all at most, and this one is past them. \
            Remove another to run it.
            """)
        /// The last `count` candidates, with why.
        let last = { (count: Int) in Dictionary(uniqueKeysWithValues: candidates.suffix(count).map { ($0, problem) }) }
        var (low, high) = (1, candidates.count)
        while low < high {
            let middle = (low + high) / 2
            let trial = compile(withheld.merging(last(middle)) { first, _ in first })
            if trial.nodeCount <= IndicatorLimits.maxNodes { high = middle } else { low = middle + 1 }
        }
        return last(high)
    }
}
