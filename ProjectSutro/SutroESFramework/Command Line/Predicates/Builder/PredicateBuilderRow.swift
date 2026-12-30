//
//  PredicateBuilderRow.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - Builder row
/// One row of the predicate builder: a key path compared with a value, or `NOT` of one such comparison. A
/// ``ComparisonRowTemplate`` shows and edits one, and ``PredicateBuilder`` checks a predicate's comparisons with it,
/// so the builder offers a predicate only when its rows read it back exactly.
///
/// A row's key is a key path of the record, or an array's size, as `event.exec.args.@count`, a number. Its value is
/// a constant, or another key of the same kind (``Value/key(_:)``), as the Security Extension compares two fields
/// (``IndicatorDraft/FieldComparison``).
public struct PredicateBuilderRow: Equatable {
    /// What a key holds. It picks the operators offered and how a typed value is read.
    public enum Kind: Hashable, Sendable, CaseIterable {
        case string, number, boolean
    }

    /// What a row compares its key with.
    public enum Value: Equatable, Sendable {
        /// A string, or a number as it's written.
        case text(String)
        /// `YES` or `NO`.
        case boolean(Bool)
        /// A set's members, each as it's written.
        case set([String])
        /// A collection's name, without its `$`.
        case collection(String)
        /// Another key path of the record, compared with the key as the event's own keys are. Empty until it's
        /// picked.
        case key(String)
        /// Nothing, for `nil`.
        case none
    }

    /// The key path on the left.
    public internal(set) var key: String
    /// What the key holds.
    public internal(set) var kind: Kind
    /// The operator, from ``operators``.
    public internal(set) var op: Operator
    /// `[c]` and `[d]`, which only a row on text keeps (``takesOptions``).
    public var options: NSComparisonPredicate.Options
    /// The value. Its case follows the operator.
    public var value: Value
    /// Is it `ANY` of a key of an array's objects or of a list of strings (``comparesWithAny(_:)``)?
    public internal(set) var isAny = false

    /// A row nobody has filled in yet: no key, `==`, and no text.
    public static let blank = PredicateBuilderRow(key: "", kind: .string, op: operators[0], options: [],
                                                  value: .text(""))

    /// The row a comparison shows, or `NOT` of one.
    ///
    /// - Parameter predicate: A comparison, or `NOT` of one.
    /// - Throws: ``PredicateBuilder/Refusal`` saying why a row can't show it exactly.
    public init(_ predicate: NSPredicate) throws(PredicateBuilder.Refusal) {
        var negated = false
        var shown = predicate
        if let not = predicate as? NSCompoundPredicate, not.compoundPredicateType == .not,
           let only = not.subpredicates.first as? NSComparisonPredicate {
            (negated, shown) = (true, only)
        }
        guard let comparison = shown as? NSComparisonPredicate else { throw .init("It isn't one comparison.") }
        let key = try Self.key(of: comparison)
        let (shape, constant) = try Self.right(of: comparison)
        let kind = Self.kind(of: key) ?? Self.kind(ofConstant: constant) ?? .string
        let sameOperator = Self.operators.filter {
            $0.type == comparison.predicateOperatorType && $0.negated == negated
        }
        let sameShape = sameOperator.filter { shape == .key ? $0.takesKey : $0.shape == shape }
        guard let op = sameShape.first(where: { $0.kinds.contains(kind) }) else {
            let word = Self.describe(comparison, negated: negated)
            let with = sameOperator.isEmpty ? "" : sameShape.isEmpty ? " with \(shape.name)" : " on \(kind.name)"
            throw .init("The builder can't show \(word)\(with).")
        }
        guard comparison.options.isSubset(of: [.caseInsensitive, .diacriticInsensitive]) else {
            throw .init("The builder shows [c] and [d] only.")
        }
        if shape == .key { try Self.checkKeys(key, constant as? String ?? "", comparison) }
        guard let value = Self.value(of: constant, shape: shape, kind: kind) else {
            throw .init("The builder can't show \(key) compared with \(Self.describe(constant)).")
        }
        self.init(key: key, kind: kind, op: op, options: comparison.options, value: value,
                  isAny: comparison.comparisonPredicateModifier == .any)
        guard self.predicate == predicate else {
            throw .init("The builder can't show \(comparison.predicateFormat) exactly.")
        }
    }

    /// - Parameters:
    ///   - key: The key path.
    ///   - kind: What it holds.
    ///   - op: The operator.
    ///   - options: `[c]` and `[d]`.
    ///   - value: The value, whose case follows the operator.
    ///   - isAny: Is it `ANY` of the key?
    init(key: String, kind: Kind, op: Operator, options: NSComparisonPredicate.Options, value: Value,
         isAny: Bool = false) {
        (self.key, self.kind, self.op, self.options, self.value, self.isAny) = (key, kind, op, options, value, isAny)
    }

    /// Does the operator take `[c]` and `[d]`? Only a comparison with text does. A collection doesn't: its own
    /// Ignore Case says how it compares, and `IN[c] $name` is refused.
    public var takesOptions: Bool {
        kind == .string && ![.none, .collection].contains(op.shape)
    }

    /// The predicate the row shows: what ``ComparisonRowTemplate`` reads back from it.
    public var predicate: NSPredicate {
        let right: NSExpression
        switch value {
        case .key(let other): right = NSExpression(forKeyPath: other)
        case .text(let text): right = NSExpression(forConstantValue: Self.constant(text, kind))
        case .boolean(let isYes): right = NSExpression(forConstantValue: NSNumber(value: isYes))
        case .set(let members):
            right = NSExpression(forAggregate: members.map { NSExpression(forConstantValue: Self.constant($0, kind)) })
        case .collection(let name): right = NSExpression(forVariable: name)
        case .none: right = NSExpression(forConstantValue: nil)
        }
        let comparison = NSComparisonPredicate(leftExpression: NSExpression(forKeyPath: key), rightExpression: right,
                                               modifier: isAny ? .any : .direct, type: op.type,
                                               options: takesOptions ? options : [])
        return op.negated ? NSCompoundPredicate(notPredicateWithSubpredicate: comparison) : comparison
    }
}


// MARK: - Reading a comparison
extension PredicateBuilderRow {
    /// - Parameter comparison: A comparison.
    /// - Returns: Its key path, as the row's key chooser shows it.
    /// - Throws: ``PredicateBuilder/Refusal`` when its left side isn't a plain key path compared directly, or with
    ///   `ANY` for a key of an array's objects or a list of strings.
    private static func key(of comparison: NSComparisonPredicate) throws(PredicateBuilder.Refusal) -> String {
        if comparison.comparisonPredicateModifier == .all { throw .init("The builder can't show ALL.") }
        let left = comparison.leftExpression
        if left.contains(where: { $0.expressionType == .subquery || $0.operandIsSubquery }) {
            throw .init("The builder can't show SUBQUERY.")
        }
        guard left.expressionType == .keyPath, let key = left.namedKeyPath else {
            throw .init(left.expressionType == .function ? "The builder can't show a function."
                        : "The builder shows a key path on the left of each comparison.")
        }
        try checkAggregates(in: key)
        if comparison.comparisonPredicateModifier == .any, !comparesWithAny(key) {
            throw .init("The builder can't show ANY.")
        }
        return key
    }

    /// - Parameter key: A key path.
    /// - Throws: ``PredicateBuilder/Refusal`` when it has an aggregate other than an array's `.@count` at its end,
    ///   or a `.@count` the Security Extension doesn't read.
    private static func checkAggregates(in key: String) throws(PredicateBuilder.Refusal) {
        guard let aggregate = key.split(separator: ".").first(where: { $0.hasPrefix("@") }) else { return }
        guard aggregate == RecordSchema.count, RecordSchema.lookup(key) == .kind(.number) else {
            throw .init("The builder can't show \(aggregate).")
        }
    }

    /// Check a comparison of two keys as the Security Extension reads it (``IndicatorDraft/FieldComparison``): no
    /// `ANY`, and two keys of the record of one kind. Its operators are the row's (``Operator/takesKey``).
    ///
    /// - Parameters:
    ///   - key: The key on the left.
    ///   - other: The key on the right, which is empty in a row that isn't filled in yet.
    ///   - comparison: The comparison.
    /// - Throws: ``PredicateBuilder/Refusal`` saying what a row can't show.
    private static func checkKeys(_ key: String, _ other: String, _ comparison: NSComparisonPredicate)
        throws(PredicateBuilder.Refusal) {
        if comparison.comparisonPredicateModifier != .direct { throw .init("The builder can't show ANY with a key.") }
        guard !other.isEmpty else { return }
        try checkAggregates(in: other)
        guard let mine = kind(of: key), let theirs = kind(of: other) else {
            throw .init("The builder can't show a comparison with a key it doesn't know.")
        }
        guard mine == theirs else {
            throw .init("The builder can't show \(key) compared with \(other), which holds \(theirs.name).")
        }
        guard !comparesWithAny(key), !comparesWithAny(other) else {
            throw .init("The builder can't show a key of a list compared with a key.")
        }
    }

    /// - Parameter comparison: A comparison.
    /// - Returns: What its right side is, and its constant: a scalar or `nil`, a set's members, a collection's
    ///   name, or another key.
    /// - Throws: ``PredicateBuilder/Refusal`` when it's something else, such as a function.
    private static func right(of comparison: NSComparisonPredicate)
        throws(PredicateBuilder.Refusal) -> (ValueShape, Any?) {
        let right = comparison.rightExpression
        switch right.expressionType {
        case .constantValue:
            return right.constantValue == nil ? (.none, nil) : (.scalar, right.constantValue)
        case .aggregate:
            guard let members = right.constantMembers else { throw .init("The builder shows a set of constants only.") }
            return (.set, members)
        case .variable:
            return (.collection, right.variable)
        case .keyPath:
            guard let other = right.namedKeyPath else { throw .init("The builder can't show a function.") }
            return (.key, other)
        case .subquery:
            throw .init("The builder can't show SUBQUERY.")
        default:
            throw .init(right.operandIsSubquery ? "The builder can't show SUBQUERY."
                        : "The builder can't show a function.")
        }
    }

    /// - Parameters:
    ///   - constant: The right side's constant: a scalar, a set's members, or a collection's name.
    ///   - shape: What the right side is.
    ///   - kind: What the key holds.
    /// - Returns: The row's value, or `nil` when a constant isn't of the key's kind.
    private static func value(of constant: Any?, shape: ValueShape, kind: Kind) -> Value? {
        switch shape {
        case .none: return Value.none
        case .key: return (constant as? String).map(Value.key)
        case .collection: return (constant as? String).map(Value.collection)
        case .set:
            let members = (constant as? [Any?] ?? []).map { text(of: $0, kind) }
            return members.contains(nil) ? nil : .set(members.compactMap { $0 })
        case .scalar:
            if kind == .boolean, let number = constant as? NSNumber, !(constant is String) {
                return number.doubleValue == 0 || number.doubleValue == 1 ? .boolean(number.boolValue) : nil
            }
            return text(of: constant, kind).map(Value.text)
        }
    }

    /// - Parameters:
    ///   - constant: A constant.
    ///   - kind: What the key holds.
    /// - Returns: The constant as a row writes it, or `nil` when it isn't of the kind: a string for text, a number
    ///   for a number.
    private static func text(of constant: Any?, _ kind: Kind) -> String? {
        switch kind {
        case .string: return constant as? String
        case .number, .boolean: return (constant as? NSNumber)?.stringValue
        }
    }

    /// - Parameters:
    ///   - text: A value as it's written.
    ///   - kind: What the key holds.
    /// - Returns: The constant: a number for a number key when it reads as one, else the text.
    static func constant(_ text: String, _ kind: Kind) -> Any {
        kind == .string ? text : number(text) ?? text
    }

    /// - Parameter text: A value as it's written.
    /// - Returns: The number it reads as, as the text parses it: a whole number up to `UInt64.max` stays exact, and
    ///   any other is a finite `Double`. `nil` for anything else.
    static func number(_ text: String) -> NSNumber? {
        if let integer = Int64(text) { return NSNumber(value: integer) }
        if let unsigned = UInt64(text) { return NSNumber(value: unsigned) }
        return Double(text).flatMap { $0.isFinite ? NSNumber(value: $0) : nil }
    }

    /// - Parameter comparison: A comparison of the editor's.
    /// - Returns: Is it a row that isn't filled in yet? It names no key, or a key that holds numbers has no number.
    static func isBlank(_ comparison: NSComparisonPredicate) -> Bool {
        let key = comparison.leftExpression.namedKeyPath ?? ""
        let right = comparison.rightExpression
        return key.isEmpty || right.expressionType == .keyPath && right.namedKeyPath?.isEmpty == true
            || kind(of: key) == .number && right.expressionType == .constantValue && right.constantValue is String
    }
}


// MARK: - Kinds
public extension PredicateBuilderRow {
    /// - Parameter key: A key path.
    /// - Returns: What the telemetry schema or a lineage field says it holds, text for each value of a list of
    ///   strings, a number for an array's size, or `nil` for an object, any other array, or a key path none of them
    ///   knows.
    static func kind(of key: String) -> Kind? {
        if let type = RecordKeyPaths.shared.nodes[key]?.type {
            if RecordSchema.lookup(key) == .kind(.strings) { return .string }
            return ["string": .string, "integer": .number, "number": .number, "boolean": .boolean][type]
        }
        if key.hasSuffix("." + RecordSchema.count), RecordSchema.lookup(key) == .kind(.number) { return .number }
        switch LineageField.all.first(where: { $0.path == key })?.kind {
        case .string, .strings: return .string
        case .number: return .number
        case .boolean: return .boolean
        case nil: return nil
        }
    }

    /// - Parameter key: A key path.
    /// - Returns: Is it compared with `ANY`? A key of an array's objects is
    ///   (``IndicatorField/comparesWithAny(at:)``), and so is a list of strings, such as `event.exec.args` or
    ///   `lineage.paths`.
    static func comparesWithAny(_ key: String) -> Bool {
        IndicatorField.comparesWithAny(at: key) || RecordSchema.lookup(key) == .kind(.strings)
            || LineageField.all.contains { $0.path == key && $0.kind == .strings }
    }

    /// - Parameter constant: A constant, or a set's members.
    /// - Returns: The kind it is, or `nil` for `nil` or a set whose members differ.
    private static func kind(ofConstant constant: Any?) -> Kind? {
        if let members = constant as? [Any?] {
            let kinds = Set(members.map { kind(ofConstant: $0) })
            return kinds.count == 1 ? kinds.first ?? nil : nil
        }
        if constant is String { return .string }
        guard let number = constant as? NSNumber else { return nil }
        return CFGetTypeID(number) == CFBooleanGetTypeID() ? .boolean : .number
    }

    /// - Parameter constant: A constant.
    /// - Returns: What a refusal calls it.
    private static func describe(_ constant: Any?) -> String {
        kind(ofConstant: constant)?.name ?? "that value"
    }

    /// - Parameters:
    ///   - comparison: A comparison no operator shows.
    ///   - negated: Is it inside `NOT`?
    /// - Returns: What a refusal calls it, such as `NOT with ==`.
    private static func describe(_ comparison: NSComparisonPredicate, negated: Bool) -> String {
        let format = comparison.predicateFormat
        let word = format.split(separator: " ").dropFirst().first.map(String.init) ?? format
        return negated ? "NOT with \(word)" : word
    }
}
