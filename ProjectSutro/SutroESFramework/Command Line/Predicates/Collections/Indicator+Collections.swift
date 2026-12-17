//
//  Indicator+Collections.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - Collections a rule uses
public extension Indicator.Rule {
    /// The collections its predicates name, once each, in the order they first appear: a rule on one event's or a
    /// threshold's predicate, or each step's in turn (``IndicatorCollections/names(in:)``).
    var collectionNames: [String] {
        var seen: Set<String> = []
        return predicates.flatMap { IndicatorCollections.names(in: $0.predicate) }.filter { seen.insert($0).inserted }
    }

    /// It with every predicate's uses of collections expanded (``IndicatorCollections/expanded(_:)``): a rule on one
    /// event's, each step of a sequence's, or a threshold's. Everything else stays as it is, and a rule that uses no
    /// collection comes back equal.
    ///
    /// - Parameter collections: The Mac's collections.
    /// - Returns: The rule to compile and match.
    /// - Throws: ``IndicatorCollections/UseProblem`` for the first predicate that can't be expanded, wrapped in
    ///   ``IndicatorCollections/UseProblem/inStep(_:_:)`` with the step's name for a sequence.
    func expanded(with collections: IndicatorCollections) throws(IndicatorCollections.UseProblem) -> Self {
        switch self {
        case .event(let predicate):
            return .event(try collections.expanded(predicate))
        case .sequence(var sequence):
            for index in sequence.steps.indices {
                do throws(IndicatorCollections.UseProblem) {
                    sequence.steps[index].predicate = try collections.expanded(sequence.steps[index].predicate)
                } catch {
                    throw .inStep(sequence.steps[index].name, error)
                }
            }
            return .sequence(sequence)
        case .threshold(var threshold):
            threshold.predicate = try collections.expanded(threshold.predicate)
            return .threshold(threshold)
        }
    }
}


// MARK: - Expanding an indicator
public extension Indicator {
    /// It with its rule's uses of collections expanded (``Rule/expanded(with:)``), for compiling and matching. Its
    /// identity and everything else stay as they are, so hits and display keep using the indicator itself.
    ///
    /// - Parameter collections: The Mac's collections.
    /// - Returns: The indicator with its rule expanded.
    /// - Throws: ``IndicatorCollections/UseProblem`` for the first predicate that can't be expanded.
    func expanded(with collections: IndicatorCollections) throws(IndicatorCollections.UseProblem) -> Indicator {
        var indicator = self
        indicator.rule = try rule.expanded(with: collections)
        return indicator
    }
}
