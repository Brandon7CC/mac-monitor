//
//  StreamFilter+Predicates.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 10/22/26.
//

import Foundation


// MARK: - Audience
/// Who a predicate's errors are written for: `macmonitor stream --predicate`, or the predicate search in Mac Monitor's
/// window.
public struct PredicateAudience: Equatable, Sendable {
    /// What the errors call the predicate, such as "--predicate".
    let name: String
    /// Where the record's keys are described.
    let schema: String
    /// The command whose help the errors point to.
    let command: String?
    /// Can it compare an event with others (``PredicateRelation``)? Only with every event at hand, not in a stream.
    let relatesEvents: Bool
    /// Can it read an event's ancestors (``LineageField``)? Only the Security Extension can, as it captures the
    /// event: a record doesn't have them.
    var readsLineage = false

    /// `macmonitor stream --predicate`.
    public static let commandLine = PredicateAudience(name: "--predicate",
                                                      schema: "'macmonitor schema' describes them.",
                                                      command: "stream", relatesEvents: false)
    /// An indicator's predicate, in Settings > Indicators, which compares one event at a time.
    public static let indicator = PredicateAudience(name: "The indicator's predicate",
                                                    schema: "Settings > Telemetry Schema describes them.", command: nil,
                                                    relatesEvents: false, readsLineage: true)
    /// The event tables' predicate search.
    public static let search = PredicateAudience(name: "The predicate",
                                                 schema: "Settings > Telemetry Schema describes them.", command: nil,
                                                 relatesEvents: true)
}


// MARK: - Key paths an audience may use
extension PredicateAudience {
    /// How many of a key path's leading keys are where the path puts them, for what the predicate is for. The
    /// predicate editor underlines the rest.
    ///
    /// A record's key path is checked against the record (``RecordKeyPaths``). An ancestor's field
    /// (``LineageField``) isn't a record's: where the predicate can read lineage, it's valid as far as it starts
    /// one, so it isn't underlined while it's typed.
    ///
    /// - Parameter keys: The key path's keys.
    /// - Returns: The number of leading keys that lead somewhere: `keys.count` for a key path the predicate may use.
    public func validKeyCount(of keys: [String]) -> Int {
        let record = RecordKeyPaths.shared.validCount(of: keys)
        guard readsLineage, record < keys.count else { return record }
        return max(record, LineageField.validCount(of: keys))
    }
}


// MARK: - Data-only predicates
/// Keeps a `--predicate` to comparing the record's values.
///
/// `NSPredicate`'s format language does more than compare. `FUNCTION(x, 'selector')` calls any Objective-C method,
/// `CAST('NSTask', 'Class')` names any class, a `SUBQUERY` variable reaches key-value coding on any value, and a key
/// path past a value (`path.release`) has key-value coding call that method on it. `macmonitor` usually runs as root,
/// so a `--predicate` made from text someone else chose could run code. Two guards make every predicate data-only:
///
/// - ``check(_:for:in:of:)-(NSPredicate,_,_,_)`` refuses, as it's parsed, a predicate with any expression but key
///   paths, constants, sets, `SELF`, and `NSPredicate`'s own arithmetic, string and aggregate functions
///   (``functions``). Each key in a key path must be one the telemetry schema names (``keys``), or an array's
///   aggregate: Foundation ends the process rather than evaluate a key that names a method such as `release`. Every
///   predicate may take a `SUBQUERY` of a record's array of objects, as `SUBQUERY(event.exec.fds, $fd, $fd.fd == 0)`,
///   whose conditions read only its variable's keys, each a key of the array's objects. `ANY` of one such key, as
///   `ANY event.exec.fds.type == "PROX_FDTYPE_PIPE"`, is evaluated as that `SUBQUERY`
///   (``NSComparisonPredicate/anyAsSubquery(of:)``). The search may also take a `SUBQUERY` of related events
///   (``PredicateRelation``), whose variable is only read for key paths: each of its values is a ``PredicateRecord``
///   (``RelatedEvents``). A `SUBQUERY` can't be inside another.
/// - ``PredicateRecord`` is what it's evaluated on: its key paths only look keys up in the record's objects, so
///   key-value coding never calls a method on a value.
enum PredicateGuard {
    /// `NSPredicate`'s own functions a predicate may use, by selector: arithmetic, bitwise, aggregates, case, and the
    /// time. Not `castObject:toType:` (CAST), and not the ones index syntax (`args[1]`) makes, which can't evaluate on
    /// a record's nested arrays anyway.
    static let functions: Set<String> = [
        "add:to:", "from:subtract:", "multiply:by:", "divide:by:", "modulus:by:", "abs:", "sqrt:", "log:", "ln:",
        "exp:", "raise:toPower:", "floor:", "ceiling:", "trunc:", "bitwiseAnd:with:", "bitwiseOr:with:",
        "bitwiseXor:with:", "leftshift:by:", "rightshift:by:", "onesComplement:", "count:", "sum:", "average:", "min:",
        "max:", "median:", "mode:", "stddev:", "lowercase:", "uppercase:", "now"
    ]
    /// The class `NSPredicate` calls its own functions on. `FUNCTION` calls them on whatever it's given instead.
    static let functionsClass = "_NSPredicateUtilities"
    /// Every key a record can have: each of the telemetry schema's key paths' keys (``RecordKeyPaths``). None if it
    /// can't be read, so every key path is refused.
    static let keys = Set(RecordKeyPaths.shared.nodes.values.flatMap(\.children))

    /// Refuse a predicate that does more than compare the record's values.
    ///
    /// - Parameters:
    ///   - predicate: The parsed predicate.
    ///   - audience: Who the error is for.
    ///   - variable: The variable of the `SUBQUERY` it's in, if it is.
    ///   - collection: The array of objects that `SUBQUERY` goes through, if it goes through one.
    /// - Throws: ``CommandLineUsageError`` naming the first part it refuses.
    static func check(_ predicate: NSPredicate, for audience: PredicateAudience, in variable: String? = nil,
                      of collection: String? = nil) throws {
        switch predicate {
        case let compound as NSCompoundPredicate:
            for case let subpredicate as NSPredicate in compound.subpredicates {
                try check(subpredicate, for: audience, in: variable, of: collection)
            }
        case let comparison as NSComparisonPredicate:
            guard comparison.predicateOperatorType != .customSelector else {
                throw refusal(comparison.predicateFormat, for: audience)
            }
            if let name = collectionUse(comparison, in: variable), audience != .indicator {
                throw collectionRefusal(name, for: audience)
            }
            try check(comparison.leftExpression, for: audience, in: variable, of: collection)
            try check(comparison.rightExpression, for: audience, in: variable, of: collection)
            try checkList(comparison, for: audience, in: variable, of: collection)
        default:
            guard ["TRUEPREDICATE", "FALSEPREDICATE"].contains(predicate.predicateFormat) else {
                throw refusal(predicate.predicateFormat, for: audience)
            }
        }
    }

    /// Refuse a comparison of a list with one value, as if the list were one: `indicators.severity MATCHES "high"`.
    /// A record's value there is a list, so the comparison matched nothing, or failed on every event, after the
    /// predicate was called valid. Each value is compared with `ANY`, `ALL` or `NONE`. The whole list is still
    /// compared with `CONTAINS`, `IN`, a set or `nil`, and its size with `@count`.
    ///
    /// Inside a `SUBQUERY` of an array of objects, a key of one object is a list only when it's an array, and `ANY`
    /// or `ALL` of a key that isn't one fails on every event.
    ///
    /// An indicator's predicate is left to its compiler, which says the same of one in its own words
    /// (``SensorProblem/mismatchedTypes(_:)``).
    ///
    /// - Parameters:
    ///   - comparison: A comparison, whose expressions are checked.
    ///   - audience: Who the error is for.
    ///   - variable: The variable of the `SUBQUERY` it's in, if it is.
    ///   - collection: The array of objects that `SUBQUERY` goes through, if it goes through one.
    /// - Throws: ``CommandLineUsageError`` naming the comparison, and what to write.
    private static func checkList(_ comparison: NSComparisonPredicate, for audience: PredicateAudience,
                                  in variable: String? = nil, of collection: String? = nil) throws {
        guard audience != .indicator else { return }
        let left = comparison.leftExpression
        let path: String?
        if let collection, let variable {
            path = left.keyPath(of: variable).map { collection + "." + $0 }
        } else {
            path = left.namedKeyPath
        }
        guard let path, !path.contains("@"), let node = RecordKeyPaths.shared.nodes[path] else { return }
        let isList = node.type == "array" || (collection == nil && node.isInArray)
        if collection != nil, !isList, comparison.comparisonPredicateModifier != .direct {
            throw CommandLineUsageError("""
                \(audience.name) can't use '\(comparison.predicateFormat)': \(left) is one value of each of \
                \(collection ?? "")'s objects, so it's compared without ANY or ALL.
                """, command: audience.command)
        }
        guard comparison.comparisonPredicateModifier == .direct, isList else { return }
        switch comparison.predicateOperatorType {
        case .contains, .in:
            return
        case .equalTo, .notEqualTo:
            /// `nil` and a set are compared with the whole list.
            let right = comparison.rightExpression
            guard right.expressionType == .constantValue,
                  right.constantValue is NSString || right.constantValue is NSNumber else { return }
        default:
            break
        }
        throw CommandLineUsageError("""
            \(audience.name) can't use '\(comparison.predicateFormat)': \(left) is a list. Compare each of its values \
            with ANY, as in ANY \(comparison.predicateFormat), or test the whole list with CONTAINS.
            """, command: audience.command)
    }

    /// Refuse an expression that does more than name or combine the record's values. Each property read is one the
    /// expression's type has: reading another raises.
    ///
    /// - Parameters:
    ///   - expression: The expression.
    ///   - audience: Who the error is for.
    ///   - variable: The variable of the `SUBQUERY` it's in, if it is.
    ///   - collection: The array of objects that `SUBQUERY` goes through, if it goes through one.
    /// - Throws: ``CommandLineUsageError`` naming the first part it refuses.
    static func check(_ expression: NSExpression, for audience: PredicateAudience, in variable: String? = nil,
                      of collection: String? = nil) throws {
        switch expression.expressionType {
        case .evaluatedObject, .anyKey:
            return
        case .keyPath:
            if let collection, let variable {
                let key = RecordKeyPaths.shared.nodes[collection]?.children.first ?? "key"
                throw CommandLineUsageError("""
                    \(audience.name) can't use '\(expression.keyPath)' inside SUBQUERY(\(collection), $\(variable), \
                    ...): its conditions compare the keys of \(collection)'s objects, as $\(variable).\(key).
                    """, command: audience.command)
            }
            try checkKeys(expression.keyPath, for: audience)
        case .constantValue:
            guard !object_isClass(expression.constantValue) else {
                throw refusal(expression.description, for: audience)
            }
        case .function where expression.function == "valueForKeyPath:":
            /// `$e.path`, a related event's key path, or `SUBQUERY(...).@count`. Anything else handed to
            /// `valueForKeyPath:`, such as a constant, names no key path and is refused.
            guard let path = expression.arguments?.first?.namedKeyPath, expression.arguments?.count == 1 else {
                throw refusal(expression.description, for: audience)
            }
            switch expression.operand.expressionType {
            case .variable where variable != nil && expression.operand.variable == variable:
                try checkKeys(path, for: audience, of: variable, in: collection)
            case .subquery where path == "@count":
                try check(expression.operand, for: audience, in: variable, of: collection)
            default:
                throw refusal(expression.description, for: audience)
            }
        case .function:
            guard functions.contains(expression.function), isFunctionsClass(expression.operand) else {
                throw refusal(expression.description, for: audience)
            }
            try expression.arguments?.forEach { try check($0, for: audience, in: variable, of: collection) }
        case .subquery:
            try checkSubquery(expression, for: audience, in: variable)
        case .aggregate where expression.collection is [NSExpression], .unionSet, .intersectSet, .minusSet:
            try expression.subexpressions.forEach { try check($0, for: audience, in: variable, of: collection) }
        default:
            /// Variables outside `$e.path`, blocks, TERNARY, FIRST, LAST and SIZE, and an aggregate of anything but
            /// expressions.
            throw refusal(expression.description, for: audience)
        }
    }

    /// Refuse a `SUBQUERY` but one of a record's array of objects, `SUBQUERY(event.exec.fds, $fd, ...)`, whose
    /// conditions read only its variable's keys, and in the search, one of related events, `SUBQUERY(process_group,
    /// $e, ...)`, whose variable is only read for key paths, outside another.
    ///
    /// - Parameters:
    ///   - subquery: The `SUBQUERY`.
    ///   - audience: Who the error is for.
    ///   - variable: The variable of the `SUBQUERY` it's in, if it is.
    /// - Throws: ``CommandLineUsageError`` saying why it's refused.
    private static func checkSubquery(_ subquery: NSExpression, for audience: PredicateAudience,
                                      in variable: String?) throws {
        guard variable == nil else {
            throw CommandLineUsageError("""
                \(audience.name) can't put a SUBQUERY inside another: compare an array's objects, or the related \
                events, in one.
                """, command: audience.command)
        }
        let path = (subquery.collection as? NSExpression)?.namedKeyPath
        if let path, RecordKeyPaths.shared.isCollection(path) {
            return try check(subquery.predicate, for: audience, in: subquery.variable, of: path)
        }
        let arrays = "an array of objects, as in SUBQUERY(event.exec.fds, $fd, $fd.fd == 0).@count > 0"
        guard audience.relatesEvents else {
            throw CommandLineUsageError("""
                \(audience.name) can't use \(subquery.description): it compares one event at a time, so a SUBQUERY \
                goes through \(arrays).
                """, command: audience.command)
        }
        guard let path, PredicateRelation(rawValue: path) != nil else {
            throw CommandLineUsageError("""
                \(audience.name) can't use \(subquery.description): a SUBQUERY goes through \(arrays), or through \
                related events, one of \(PredicateRelation.names), as in SUBQUERY(process_group, $e, \
                $e.es_event_type == "ES_EVENT_TYPE_NOTIFY_CREATE").@count > 0.
                """, command: audience.command)
        }
        try check(subquery.predicate, for: audience, in: subquery.variable)
    }

    /// Refuse a key path with a key no record has.
    ///
    /// - Parameters:
    ///   - keyPath: The key path.
    ///   - audience: Who the error is for.
    ///   - variable: The `SUBQUERY`'s variable it follows, if it does.
    ///   - collection: The array of objects that `SUBQUERY` goes through, whose objects the key path starts at.
    /// - Throws: ``CommandLineUsageError`` naming the first such key, and the one meant if it's close.
    private static func checkKeys(_ keyPath: String, for audience: PredicateAudience,
                                  of variable: String? = nil, in collection: String? = nil) throws {
        if let collection, let variable {
            return try checkElementKeys(keyPath, for: audience, of: variable, in: collection)
        }
        if variable == nil, let first = keyPath.split(separator: ".").first,
           let relation = PredicateRelation(rawValue: String(first)) {
            guard audience.relatesEvents else { throw relationsRefusal("'\(keyPath)'", for: audience) }
            throw CommandLineUsageError("""
                \(audience.name) can't use '\(keyPath)': \(relation.rawValue) is related events, compared in a \
                SUBQUERY, as in SUBQUERY(\(relation.rawValue), $e, $e.es_event_type == \
                "ES_EVENT_TYPE_NOTIFY_EXEC").@count > 0.
                """, command: audience.command)
        }
        /// The key path without an aggregate at its end, as `lineage.paths` is for `lineage.paths.@count`.
        let parts = keyPath.split(separator: ".")
        let isAggregate = PredicateRecord.aggregates.contains(String(parts.last ?? ""))
        let field = isAggregate ? parts.dropLast().joined(separator: ".") : keyPath
        if IndicatorField(path: field)?.lineageOffset != nil {
            guard audience.readsLineage, variable == nil else {
                throw CommandLineUsageError("""
                    \(audience.name) can't use '\(keyPath)': a process's ancestors, and its own command line under \
                    lineage, are read by indicators, as the Security Extension captures an event. A record doesn't \
                    have them.
                    """, command: audience.command)
            }
            guard field == keyPath else {
                throw CommandLineUsageError("""
                    \(audience.name) can't use '\(keyPath)': an ancestor's list isn't counted or aggregated. Records \
                    don't have a process's ancestors, so the predicate search couldn't check it. ANY compares the \
                    list's values.
                    """, command: audience.command)
            }
            return
        }
        /// `$e.` before a related event's key path, as typed.
        let lead = variable.map { "$\($0)." } ?? ""
        let path = keyPath.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        for key in path where !keys.contains(key) && !PredicateRecord.aggregates.contains(key) {
            let suggestion = CommandLineSuggestion.didYouMean(key, among: keys.sorted())
            throw CommandLineUsageError("""
                \(audience.name) can't use '\(lead)\(keyPath)': '\(key)' isn't a key in Mac Monitor's records.\
                \(suggestion) \(audience.schema)
                """, command: audience.command)
        }
        /// Each key is a record's somewhere: is it where the key path puts it?
        let valid = RecordKeyPaths.shared.validCount(of: path)
        guard valid < path.count else { return }
        let parent = path.prefix(valid).filter { !$0.hasPrefix("@") }.joined(separator: ".")
        let place = parent.isEmpty ? "'\(path[valid])' isn't a key at the top of a record"
            : "'\(lead)\(parent)' has no key '\(path[valid])'"
        let meant = RecordKeyPaths.shared.suggestion(for: path).map { " Did you mean '\(lead)\($0)'?" } ?? ""
        throw CommandLineUsageError("""
            \(audience.name) can't use '\(lead)\(keyPath)': \(place).\(meant) \(audience.schema)
            """, command: audience.command)
    }

    /// Refuse a key path that isn't one of an array's objects': `$fd.path` in `SUBQUERY(event.exec.fds, $fd, ...)`.
    ///
    /// - Parameters:
    ///   - keyPath: The key path after the variable.
    ///   - audience: Who the error is for.
    ///   - variable: The `SUBQUERY`'s variable.
    ///   - collection: The array of objects it goes through.
    /// - Throws: ``CommandLineUsageError`` naming the first key the objects don't have, and the one meant if it's
    ///   close.
    private static func checkElementKeys(_ keyPath: String, for audience: PredicateAudience, of variable: String,
                                         in collection: String) throws {
        let parent = collection.split(separator: ".").map(String.init)
        let keys = keyPath.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        let valid = RecordKeyPaths.shared.validCount(of: parent + keys) - parent.count
        guard valid < keys.count else { return }
        let named = keys.prefix(valid).filter { !$0.hasPrefix("@") }
        let choices = RecordKeyPaths.shared.nodes[([collection] + named).joined(separator: ".")]?.children ?? []
        let suggestion = CommandLineSuggestion.didYouMean(keys[valid], among: choices)
        let place = named.isEmpty ? "\(collection)'s objects have"
            : "'$\(variable).\(named.joined(separator: "."))' has"
        throw CommandLineUsageError("""
            \(audience.name) can't use '$\(variable).\(keyPath)': \(place) no key '\(keys[valid])'.\(suggestion) \
            \(audience.schema)
            """, command: audience.command)
    }

    /// Is an expression `NSPredicate`'s own functions class, as the operand of a function it parsed?
    ///
    /// - Parameter operand: A function's operand.
    /// - Returns: `true` for the class, `false` for anything `FUNCTION` was given.
    private static func isFunctionsClass(_ operand: NSExpression) -> Bool {
        guard operand.expressionType == .constantValue, let value = operand.constantValue, object_isClass(value),
              let type = value as? AnyClass else { return false }
        return NSStringFromClass(type) == functionsClass
    }

    /// The usage error for a part of a predicate that's refused.
    ///
    /// - Parameters:
    ///   - part: The part, as `NSPredicate` writes it.
    ///   - audience: Who the error is for.
    /// - Returns: The error.
    private static func refusal(_ part: String, for audience: PredicateAudience) -> CommandLineUsageError {
        return CommandLineUsageError("""
            \(audience.name) can't use \(part). It compares the record's values, with NSPredicate's operators and \
            functions such as lowercase(), but doesn't call methods, cast, or take variables outside a SUBQUERY or \
            indexes: use ANY for an array's values or a key of its objects, .@count for its size, and SUBQUERY for \
            several keys of the same object.
            """, command: audience.command)
    }

    /// - Parameters:
    ///   - part: The `SUBQUERY` or related events, as `NSPredicate` writes it.
    ///   - audience: Who the error is for, which can't relate events.
    /// - Returns: The usage error for a `SUBQUERY` or related events.
    private static func relationsRefusal(_ part: String, for audience: PredicateAudience) -> CommandLineUsageError {
        CommandLineUsageError("""
            \(audience.name) can't use \(part). It compares one event at a time: related events \
            (\(PredicateRelation.names)) need every event at hand, in Mac Monitor's predicate search.
            """, command: audience.command)
    }
}
