//
//  Indicator+Rule.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 11/15/26.
//

import Foundation


// MARK: - Rules
public extension Indicator {
    /// What an indicator matches: a predicate on one event's record, a sequence of events whose steps are each such
    /// a predicate, or a threshold, a number of events that each match one.
    enum Rule: Hashable, Sendable {
        /// A predicate on one event's record, as `macmonitor stream --predicate` takes one.
        case event(String)
        /// Several events, each matching a step's predicate, within a time window.
        case sequence(IndicatorSequence)
        /// A number of events, each matching its predicate, within a time window.
        case threshold(IndicatorThreshold)

        /// What an indicator's `kind` says its rule is, as it's saved and as a pack ships it.
        public enum Kind: String, CaseIterable, Sendable {
            /// A predicate on one event: what an indicator without a `kind` is.
            case event
            /// A sequence of events.
            case sequence
            /// A number of events within a window.
            case threshold

            /// The first release whose Security Extension runs it.
            public var since: ReleaseVersion {
                switch self {
                case .event: ReleaseVersion(3, 1, 0)
                case .sequence: ReleaseVersion(3, 2, 0)
                case .threshold: ReleaseVersion(3, 4, 0)
                }
            }

            /// What the editor's Kind control calls it.
            public var title: String {
                switch self {
                case .event: "One event"
                case .sequence: "Sequence"
                case .threshold: "Threshold"
                }
            }

            /// What the editor calls rules of the kind, in the plural, as its line on what the Security Extension
            /// can't run names them (``IndicatorRuleDraft/kindNotice(runs:)``).
            public var plural: String {
                switch self {
                case .event: "rules on one event"
                case .sequence: "sequences"
                case .threshold: "thresholds"
                }
            }
        }

        /// Its kind.
        public var kind: Kind {
            switch self {
            case .event: .event
            case .sequence: .sequence
            case .threshold: .threshold
            }
        }

        /// Its predicates, each with the step it's for: one, unnamed, for a rule on one event or a threshold, or each
        /// step's, in order, for a sequence.
        public var predicates: [(step: String?, predicate: String)] {
            switch self {
            case .event(let predicate): [(nil, predicate)]
            case .sequence(let sequence): sequence.steps.map { ($0.name, $0.predicate) }
            case .threshold(let threshold): [(nil, threshold.predicate)]
            }
        }

        /// It as text, for a log or a terminal: the predicate, a sequence's order, window and keys, then each step
        /// on its own line as its name, its predicate and its joins, or a threshold's count, window and keys
        /// (``IndicatorThreshold/summary``), then its predicate on the next line.
        public var text: String {
            switch self {
            case .event(let predicate):
                return predicate
            case .sequence(let sequence):
                let keys = sequence.by.isEmpty ? "" : " by \(sequence.by.joined(separator: ", "))"
                let count = sequence.atLeast < sequence.steps.count ? ", at least \(sequence.atLeast)" : ""
                let head = "\(sequence.order.rawValue) within \(sequence.within)s\(keys)\(count)"
                return ([head] + sequence.steps.map { step in
                    let joins = step.join.map { " [\($0.field) == \($0.step).\($0.stepField)]" }.joined()
                    return "\(step.name): \(step.predicate)\(joins)"
                }).joined(separator: "\n")
            case .threshold(let threshold):
                return "\(threshold.summary)\n\(threshold.predicate)"
            }
        }

        /// It with another predicate: a rule on one event's, or a threshold's, whose count, window and keys stay.
        ///
        /// - Parameter predicate: The predicate.
        /// - Returns: The rule, or `nil` for a sequence, each of whose steps has a predicate of its own.
        public func replacingPredicate(with predicate: String) -> Rule? {
            switch self {
            case .event:
                return .event(predicate)
            case .sequence:
                return nil
            case .threshold(var threshold):
                threshold.predicate = predicate
                return .threshold(threshold)
            }
        }
    }

    /// The predicate it matches one event with, or `nil` for a sequence or a threshold, which only tag an event
    /// together with others.
    var predicate: String? {
        if case .event(let predicate) = rule { predicate } else { nil }
    }

    /// Its sequence, or `nil` for another kind of rule.
    var sequence: IndicatorSequence? {
        if case .sequence(let sequence) = rule { sequence } else { nil }
    }

    /// Its threshold, or `nil` for another kind of rule.
    var threshold: IndicatorThreshold? {
        if case .threshold(let threshold) = rule { threshold } else { nil }
    }

    /// The predicate this build matches each event with for it on its own, as `NSPredicate` does: its own, for a rule
    /// on one event this build can run (``isSupported``), and `nil` for one that needs a newer Mac Monitor, or for a
    /// sequence or a threshold, which only the Security Extension's engine runs (``CompiledIndicators``).
    var eventPredicate: String? {
        isSupported ? predicate : nil
    }

    /// Can this build run it? Only when it names no ``minEngine`` newer than ``engineVersion``. One that can't is kept,
    /// and shown as needing a newer Mac Monitor, but never run.
    var isSupported: Bool {
        minEngine.map { $0 <= Self.engineVersion } ?? true
    }

    /// The Mac Monitor release whose indicator engine this build is. An indicator pack's entry whose `minEngine` is
    /// newer isn't run. It's bumped with every release, which a test checks against the project's version.
    static let engineVersion = ReleaseVersion(3, 4, 0)
}
