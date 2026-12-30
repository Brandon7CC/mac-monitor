//
//  StreamFilter+CollectionUse.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - Collections outside an indicator
/// `IN $name` names a collection only in an indicator's predicate, which Mac Monitor and the Security Extension
/// expand before they read it. The predicate check (``PredicateGuard``) refuses one anywhere else, saying so.
extension PredicateGuard {
    /// - Parameters:
    ///   - comparison: A comparison.
    ///   - variable: The variable of the `SUBQUERY` it's in, if it is.
    /// - Returns: The collection `IN $name` names, without `$`, or `nil` when it isn't such a use.
    static func collectionUse(_ comparison: NSComparisonPredicate, in variable: String?) -> String? {
        let right = comparison.rightExpression
        guard comparison.predicateOperatorType == .in, right.expressionType == .variable,
              right.variable != variable else { return nil }
        return right.variable
    }

    /// Only an indicator's predicate names a collection: Mac Monitor and the Security Extension expand its uses
    /// before they read it (``IndicatorCollections/expanded(_:)``). Anywhere else, `IN $name` is refused saying so.
    ///
    /// - Parameters:
    ///   - name: The collection's name, without `$`.
    ///   - audience: Who the error is for.
    /// - Returns: The usage error, pointing a stream to `--indicator`.
    static func collectionRefusal(_ name: String, for audience: PredicateAudience) -> CommandLineUsageError {
        let instead = audience == .commandLine
            ? "Stream an indicator that uses it with --indicator NAME, or write its values as a set"
            : "Write its values as a set"
        return CommandLineUsageError("""
            \(audience.name) can't use IN $\(name): only an indicator's predicate names a collection. \(instead), as \
            in target_path IN {"/bin/sh", "/bin/zsh"}.
            """, command: audience.command)
    }
}
