//
//  IndicatorThreshold+Validation.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - Limits
public extension IndicatorThreshold {
    /// What a threshold may be. Each key it counts holds a few buckets of counts in the Security Extension, so the
    /// count, window and keys stay small.
    enum Limits {
        /// How many matches within the window tag an event.
        public static let matches = 2...1_000
        /// How many seconds its window is: a second to a day, as a sequence's.
        public static let within = IndicatorSequence.Limits.within
        /// How many seconds a key stays quiet once it tags, when it does: a second to a day, as the window.
        public static let suppress = within
        /// How many key paths `by` names, each once: every one is read and hashed for each event it counts.
        public static let byPaths = IndicatorSequence.Limits.byPaths
    }

    /// Why it can't be used, or `nil` when it can: its shape, as ``shapeProblem`` checks it, then its predicate, as a
    /// rule on one event's is checked (``Indicator/problem(with:)``). Its predicate is read as it is, so an
    /// indicator's uses of collections are expanded before this is asked.
    var problem: String? {
        shapeProblem ?? Indicator.problem(with: predicate)
    }

    /// Why the Security Extension can't run it, or `nil` when it can: its shape, then its predicate, as the Security
    /// Extension compiles a rule on one event's (``IndicatorCompiler``). Its predicate is read as it is, as
    /// ``problem`` reads it.
    var sensorProblem: String? {
        shapeProblem ?? IndicatorCompiler.problem(with: predicate)?.description
    }

    /// Why its count, window, suppression and keys don't make a threshold, or `nil` when they do. It counts 2 to 1000
    /// matches in a window of a second to a day, stays quiet for a second to a day when it does, and `by` is a short
    /// list of key paths an event's record has, without repeats.
    var shapeProblem: String? {
        guard Limits.matches.contains(matches) else {
            return "A threshold counts \(Limits.matches.lowerBound) to \(Limits.matches.upperBound) matches, not "
                + "\(matches)."
        }
        guard Limits.within.contains(within) else {
            return "Its window, within, is a second to a day, not \(within) seconds."
        }
        if let suppress, !Limits.suppress.contains(suppress) {
            return "suppress is a second to a day, not \(suppress) seconds."
        }
        guard by.count <= Limits.byPaths else {
            return "by names at most \(Limits.byPaths) key paths, not \(by.count)."
        }
        guard Set(by).count == by.count else { return "by names a key path twice." }
        return by.lazy.compactMap(Indicator.keyPathProblem).first
    }
}
