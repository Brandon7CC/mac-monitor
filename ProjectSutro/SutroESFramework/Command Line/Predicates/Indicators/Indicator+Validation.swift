//
//  Indicator+Validation.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 11/8/26.
//

import Foundation


// MARK: - Limits
public extension Indicator {
    /// How long an indicator's fields may be. An indicator past one doesn't decode, and the Security Extension refuses
    /// it. They're kept in code, not the telemetry schema, whose validator has no lengths or counts.
    enum Limits {
        /// The most Unicode scalars in a name. Scalars, not characters, so combining marks can't stretch one
        /// character past any size: a name ships in every record that matches.
        public static let name = 128
        /// The most UTF-8 bytes in a description: 2 KiB.
        public static let descriptionBytes = 2_048
        /// The most Unicode scalars in an SF Symbol's name.
        public static let symbol = 64
        /// What a technique looks like: `T1059`, or a sub-technique, `T1059.002`.
        public static let technique = #"^T\d{4}(\.\d{3})?$"#
    }

    /// Which field is past its limit, and how, or `nil` when every one is within its own.
    var limitProblem: String? {
        if name.unicodeScalars.count > Limits.name { return "Its name is longer than \(Limits.name) characters." }
        if description.utf8.count > Limits.descriptionBytes {
            return "Its description is longer than \(Limits.descriptionBytes / 1_024) KiB."
        }
        if symbol.unicodeScalars.count > Limits.symbol {
            return "Its symbol's name is longer than \(Limits.symbol) characters."
        }
        if let technique, !Self.isTechnique(technique) {
            return "Its technique '\(technique)' isn't an ATT&CK technique, such as T1059 or T1059.002."
        }
        return nil
    }

    /// Whether a string is an ATT&CK technique, as ``Limits/technique`` describes one.
    ///
    /// - Parameter technique: The technique to check.
    /// - Returns: `true` for `T1059` or `T1059.002`, `false` otherwise.
    static func isTechnique(_ technique: String) -> Bool {
        technique.range(of: Limits.technique, options: .regularExpression) != nil
    }

    /// Why a key path a rule shares between events can't be compared, or `nil` when it can: a sequence's `by` or a
    /// join's, or a threshold's `by`.
    ///
    /// - Parameter path: A record's key path.
    /// - Returns: The reason, such as a key the telemetry schema doesn't have.
    internal static func keyPathProblem(_ path: String) -> String? {
        do {
            _ = try IndicatorField.record(path)
            return nil
        } catch {
            return error.description
        }
    }

    /// Why the Security Extension can't run its rule, or `nil` when it can (``IndicatorCompiler``), with its uses of
    /// collections expanded first, as the Security Extension expands them. It's set whenever ``problem(with:)`` is,
    /// and also for a predicate Mac Monitor can match on a record but the Security Extension can't on an event, such
    /// as one that names no event type.
    ///
    /// - Parameter collections: The collections its predicates can name: the Mac's.
    /// - Returns: The reason, or `nil` when it can run.
    func sensorProblem(with collections: IndicatorCollections) -> String? {
        expandedProblem(with: collections) { rule in
            switch rule {
            case .event(let predicate): IndicatorCompiler.problem(with: predicate)?.description
            case .sequence(let sequence): sequence.sensorProblem
            case .threshold(let threshold): threshold.sensorProblem
            }
        }
    }
}
