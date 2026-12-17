//
//  PredicateBuilderRow+Operators.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - Operators
public extension PredicateBuilderRow {
    /// What an operator compares the key with.
    enum ValueShape: Hashable, Sendable {
        /// A string, a number, or `YES` or `NO`.
        case scalar
        /// A set of constants, as `IN {"a", "b"}`.
        case set
        /// One of the Mac's collections, as `IN $name`.
        case collection
        /// `nil`.
        case none
        /// Another key of the record. No operator has this shape: an operator that ``Operator/takesKey`` compares
        /// with a scalar, or with a key.
        case key
    }

    /// One choice in a row's operator menu: an operator, `NOT` of one, or a check for `nil`.
    struct Operator: Hashable, Sendable {
        /// What the menu calls it.
        public let title: String
        /// The comparison's operator.
        public let type: NSComparisonPredicate.Operator
        /// Is the comparison inside `NOT`?
        public let negated: Bool
        /// What it compares the key with.
        public let shape: ValueShape
        /// The kinds of key it's offered for.
        public let kinds: Set<Kind>
        /// Its group in the menu, which a separator sets apart from the next.
        public let group: Int

        /// The operators a key compared with another key takes (``IndicatorDraft/FieldComparison/operators``). The
        /// kinds that offer each are the operator's own: ordering is for numbers, and `BEGINSWITH` and `ENDSWITH` are
        /// for text.
        private static let keyTypes: Set<NSComparisonPredicate.Operator> = [
            .equalTo, .notEqualTo, .lessThan, .lessThanOrEqualTo, .greaterThan, .greaterThanOrEqualTo, .beginsWith,
            .endsWith,
        ]

        /// Can the key be compared with another key with it, rather than with a constant? Not inside `NOT`.
        public var takesKey: Bool {
            !negated && shape == .scalar && Self.keyTypes.contains(type)
        }

        /// The operators the Security Extension's compiler reads. Every context the builder shows in is an
        /// indicator's, so what it refuses, as `MATCHES`, is never offered.
        private static let compiled: Set<NSComparisonPredicate.Operator> = Set(PredicateBuilderRow.operators.map(\.type)
            .filter { type in
                let side = NSExpression(forConstantValue: nil)
                let probe = NSComparisonPredicate(leftExpression: side, rightExpression: side, modifier: .direct,
                                                  type: type, options: [])
                return (try? IndicatorDraft.Builder.operator(of: probe)) != nil
            })

        /// Does the Security Extension run it? The compiler refuses `MATCHES`, and a row saved with it keeps it
        /// (``PredicateBuilderRow/offeredOperators(event:)``).
        public var isCompiled: Bool {
            Self.compiled.contains(type)
        }
    }

    /// Every operator a row shows, in the menu's order, titled as the predicate's text writes it. Text and numbers
    /// share `==`, `!=`, the sets, the collections and `nil`. `NOT` is offered where it reads as one operator, such as
    /// `NOT CONTAINS`. A collection's title is `IN $`, which its name follows in the value's menu.
    static let operators: [Operator] = ([
        ("==", .equalTo, false, .scalar, all, 0),
        ("!=", .notEqualTo, false, .scalar, all, 0),
        ("CONTAINS", .contains, false, .scalar, onText, 1),
        ("NOT CONTAINS", .contains, true, .scalar, onText, 1),
        ("BEGINSWITH", .beginsWith, false, .scalar, onText, 1),
        ("NOT BEGINSWITH", .beginsWith, true, .scalar, onText, 1),
        ("ENDSWITH", .endsWith, false, .scalar, onText, 1),
        ("NOT ENDSWITH", .endsWith, true, .scalar, onText, 1),
        ("LIKE", .like, false, .scalar, onText, 2),
        ("NOT LIKE", .like, true, .scalar, onText, 2),
        ("MATCHES", .matches, false, .scalar, onText, 2),
        ("NOT MATCHES", .matches, true, .scalar, onText, 2),
        ("<", .lessThan, false, .scalar, onNumbers, 1),
        ("<=", .lessThanOrEqualTo, false, .scalar, onNumbers, 1),
        (">", .greaterThan, false, .scalar, onNumbers, 1),
        (">=", .greaterThanOrEqualTo, false, .scalar, onNumbers, 1),
        ("IN", .in, false, .set, onTextOrNumbers, 3),
        ("NOT IN", .in, true, .set, onTextOrNumbers, 3),
        /// A collection's entries are text, which a number never equals.
        ("IN $", .in, false, .collection, onText, 3),
        ("NOT IN $", .in, true, .collection, onText, 3),
        ("== nil", .equalTo, false, .none, all, 4),
        ("!= nil", .notEqualTo, false, .none, all, 4),
    ] as [(String, NSComparisonPredicate.Operator, Bool, ValueShape, Set<Kind>, Int)]).map {
        Operator(title: $0, type: $1, negated: $2, shape: $3, kinds: $4, group: $5)
    }

    /// The kinds each part of the menu is offered for.
    private static let all = Set(Kind.allCases), onText: Set<Kind> = [.string], onNumbers: Set<Kind> = [.number]
    private static let onTextOrNumbers: Set<Kind> = [.string, .number]

    /// - Parameter op: One of the row's operators.
    /// - Returns: What the row's menu calls it. A row that writes `ANY` says `ANY` before it, and `NONE` before the
    ///   title of an operator inside `NOT` without its `NOT`, since `NOT ANY` holds when no value does.
    func title(of op: Operator) -> String {
        guard isAny else { return op.title }
        guard op.negated, let positive = Self.operators.first(where: {
            !$0.negated && $0.type == op.type && $0.shape == op.shape
        }) else { return "ANY " + op.title }
        return "NONE " + positive.title
    }

    /// Can the row's key be `nil`? Not a key `ANY` compares, whose values are never `nil`. Not an array's size, which
    /// is compared as a number and which a rule reads only through `.@count`: no check for `nil` is offered for it,
    /// by decision. For any other, the telemetry schema says (``RecordSchema/canBeNil(_:event:)``), and a key it
    /// doesn't have, such as an ancestor's, can be `nil`.
    ///
    /// - Parameter event: The event the predicate is about, as `exec`, or `nil` for any event.
    /// - Returns: Is a check for `nil` ever true?
    func canBeNil(event: String?) -> Bool {
        !isAny && RecordSchema.canBeNil(key, event: event)
    }

    /// - Parameters:
    ///   - op: An operator.
    ///   - event: The event the predicate is about, as `exec`, or `nil` for any event.
    /// - Returns: Is it valid for the row's key? The key's kind takes it, the Security Extension runs it
    ///   (``Operator/isCompiled``), and a check for `nil` can be true (``canBeNil(event:)``).
    func offers(_ op: Operator, event: String?) -> Bool {
        op.isCompiled && op.kinds.contains(kind) && (op.shape != .none || canBeNil(event: event))
    }

    /// - Parameter event: The event the predicate is about, as `exec`, or `nil` for any event.
    /// - Returns: The operators the row's menu offers, in the menu's order: those valid for its key, and the row's own
    ///   operator, which a saved text may use though its key doesn't offer it, so opening never rewrites the text.
    func offeredOperators(event: String?) -> [Operator] {
        Self.operators.filter { $0 == op || offers($0, event: event) }
    }
}

public extension PredicateBuilderRow.ValueShape {
    /// What a refusal calls a value of the shape.
    var name: String {
        switch self {
        case .scalar: "a value"
        case .set: "a set"
        case .collection: "a collection"
        case .none: "nil"
        case .key: "a key"
        }
    }
}

public extension PredicateBuilderRow.Kind {
    /// What a refusal calls a value of the kind.
    var name: String {
        switch self {
        case .string: "text"
        case .number: "a number"
        case .boolean: "YES or NO"
        }
    }
}


// MARK: - Editing
public extension PredicateBuilderRow {
    /// Change the key. Its kind follows the schema, and keeps the row's for a key the schema doesn't know. A key of
    /// an array's objects or a list of strings is compared with `ANY` (``comparesWithAny(_:)``). An operator the new
    /// key doesn't offer (``offeredOperators(event:)``) becomes `==`, and the value follows, unless the key is the
    /// row's own again. A value that's another key goes back to a constant when the keys are no longer of one kind,
    /// or the key is one `ANY` compares.
    ///
    /// - Parameters:
    ///   - key: The key path, as typed or chosen.
    ///   - event: The event the predicate is about, as `exec`, or `nil` for any event.
    mutating func setKey(_ key: String, event: String?) {
        let isSame = key == self.key
        self.key = key
        isAny = Self.comparesWithAny(key)
        if isAny { useAnotherKey(false) }
        let kind = Self.kind(of: key) ?? (self.kind == .boolean ? .string : self.kind)
        let kindChanged = kind != self.kind
        self.kind = kind
        if !isSame, !offers(op, event: event) {
            setOperator(Self.operators[0])
        } else if kindChanged {
            setOperator(op)
        }
        if kindChanged, case .key(let other) = value, !other.isEmpty, Self.kind(of: other) != kind {
            useAnotherKey(false)
        }
    }

    /// Change the operator. The value keeps what it can: a scalar becomes a set's one member, a set's first member
    /// becomes the scalar, and a key on `YES` or `NO` starts at `YES`. A key that holds numbers keeps only numbers.
    ///
    /// - Parameters:
    ///   - op: An operator offered for the row's kind.
    ///   - collections: The Mac's collections' names, the first of which a collection starts at.
    mutating func setOperator(_ op: Operator, collections: [String] = []) {
        let typed: [String] = switch value {
        case .text(let text): text.isEmpty ? [] : [text]
        case .set(let members): members
        case .boolean, .collection, .key, .none: []
        }
        let comparesKeys = comparesWithKey && op.takesKey
        self.op = op
        switch op.shape {
        case .scalar:
            if comparesKeys { break }
            value = kind == .boolean ? .boolean(value != .boolean(false)) : .text(typed.first(where: takes) ?? "")
        case .set: value = .set(typed.filter(takes))
        case .collection: if case .collection = value {} else { value = .collection(collections.first ?? "") }
        case .none: value = .none
        case .key: break
        }
    }

    /// Does the row compare its key with another key?
    var comparesWithKey: Bool {
        if case .key = value { true } else { false }
    }

    /// Can the row compare its key with another key? Its operator takes one (``Operator/takesKey``), and its key isn't
    /// one `ANY` compares.
    var offersAnotherKey: Bool {
        op.takesKey && !isAny
    }

    /// Compare the key with another key, or with a constant again.
    ///
    /// - Parameter on: Compare with another key, which is empty until it's picked. A row that doesn't
    ///   ``offersAnotherKey`` stays as it is. Off, the value is empty, or `YES` for a Boolean.
    mutating func useAnotherKey(_ on: Bool) {
        if on {
            if offersAnotherKey, !comparesWithKey { value = .key("") }
        } else if comparesWithKey {
            value = kind == .boolean ? .boolean(true) : .text("")
        }
    }

    /// Change the other key the row compares its key with.
    ///
    /// - Parameter other: The key path, as typed or chosen.
    mutating func setComparedKey(_ other: String) {
        if comparesWithKey { value = .key(other) }
    }

    /// Change the value to one typed. A key the schema says holds numbers takes only numbers, and no number while
    /// one's typed, which writes no text (``isBlank(_:)``).
    ///
    /// - Parameter value: The text or the set's members typed.
    /// - Returns: Was it taken? The row keeps its value when it wasn't.
    @discardableResult
    mutating func setTyped(_ value: Value) -> Bool {
        switch value {
        case .text(let text) where !text.isEmpty && !takes(text): return false
        case .set(let members) where !members.allSatisfy(takes): return false
        default: self.value = value
        }
        return true
    }

    /// - Parameter text: A value as it's written.
    /// - Returns: Does the row's key take it? One the schema says holds numbers takes only a number.
    private func takes(_ text: String) -> Bool {
        Self.kind(of: key) != .number || Self.number(text) != nil
    }

    /// Turn `[c]` or `[d]` on or off.
    ///
    /// - Parameter option: `.caseInsensitive` or `.diacriticInsensitive`.
    mutating func toggle(_ option: NSComparisonPredicate.Options) {
        options.formSymmetricDifference(option)
    }
}
