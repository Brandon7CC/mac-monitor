//
//  IndicatorFact.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/11/26.
//

import Foundation


// MARK: - A fact
/// One fact of a recorded event that Start from an Event offers as a condition: a key path, its value, and how to
/// compare it. A ticked fact writes one clause of the predicate (``clause``). Nothing about a fact is saved. It only
/// writes ordinary predicate text into the editor's draft.
public struct IndicatorFact: Identifiable, Hashable, Sendable {
    /// A fact's value as the record has it.
    public enum Value: Hashable, Sendable {
        case string(String)
        /// A number, as the record writes it.
        case number(String)
        case boolean(Bool)
    }

    /// How a fact compares its key path with its text.
    public enum Comparison: Hashable, Sendable {
        case `is`, isNot, beginsWith, endsWith, contains, lessThan, greaterThan
        /// The path in any user's home folder, as a `LIKE` pattern with `/Users/*/`.
        case anyUserLike
        /// One of the values a collection holds, by its name and its title.
        case inCollection(name: String, title: String)

        /// Its name in the fact's popup.
        public var title: String {
            switch self {
            case .is: "is"
            case .isNot: "is not"
            case .beginsWith: "begins with"
            case .endsWith: "ends with"
            case .contains: "contains"
            case .lessThan: "is less than"
            case .greaterThan: "is greater than"
            case .anyUserLike: "is, for any user"
            case .inCollection(_, let title): "is in \(title)"
            }
        }

        /// The operator a clause writes, or `nil` for one written its own way.
        var symbol: String? {
            switch self {
            case .is: "=="
            case .isNot: "!="
            case .beginsWith: "BEGINSWITH"
            case .endsWith: "ENDSWITH"
            case .contains: "CONTAINS"
            case .lessThan: "<"
            case .greaterThan: ">"
            case .anyUserLike: "LIKE"
            case .inCollection: nil
            }
        }
    }

    /// The record key path, keys joined by dots.
    public let keyPath: String
    /// What the picker calls it, such as "Program".
    public let label: String
    /// Its value in the event.
    public let value: Value
    /// The comparisons its popup offers.
    public let comparisons: [Comparison]
    /// The comparison picked. ``choose(_:)`` changes it.
    public private(set) var comparison: Comparison
    /// The value the clause compares with, as typed.
    public var text: String
    /// Does it write a clause?
    public var isTicked: Bool
    /// Is it listed under More Facts?
    public let isMore: Bool
    /// Is it the event's type, which always writes `event.<key> != nil`?
    public let isEventType: Bool
    /// The clause it writes as it is, whatever its comparison and text, or `nil` for one written from them. An exec's
    /// standard descriptor writes its `SUBQUERY` (``IndicatorFactCatalog/descriptorFacts(in:)``).
    public let fixedClause: String?

    /// Its key path, or its fixed clause, as several facts on `event.exec.fds` share a key path.
    public var id: String { fixedClause ?? keyPath }

    /// - Parameters:
    ///   - keyPath: The record key path.
    ///   - label: What the picker calls it.
    ///   - value: Its value in the event.
    ///   - comparisons: The comparisons offered, the first picked.
    ///   - isTicked: Does it start ticked?
    ///   - isMore: Is it under More Facts?
    ///   - isEventType: Is it the event's type?
    ///   - fixedClause: The clause it writes as it is, or `nil` for one written from its comparison and text.
    init(keyPath: String, label: String, value: Value, comparisons: [Comparison], isTicked: Bool = false,
         isMore: Bool = false, isEventType: Bool = false, fixedClause: String? = nil) {
        (self.keyPath, self.label, self.value, self.comparisons) = (keyPath, label, value, comparisons)
        (self.isTicked, self.isMore, self.isEventType) = (isTicked, isMore, isEventType)
        self.fixedClause = fixedClause
        comparison = comparisons.first ?? .is
        text = ""
        text = suggestion(for: comparison)
    }

    /// Pick a comparison, and write its suggested text: the value, its folder or name for a path, nothing for
    /// contains, the any user pattern, or the collection's `$name`.
    ///
    /// - Parameter comparison: The comparison.
    public mutating func choose(_ comparison: Comparison) {
        self.comparison = comparison
        text = suggestion(for: comparison)
    }

    /// The clause it writes: the key path, the operator and the text as a predicate constant. A Boolean writes its
    /// own value, "is in" the collection's name whatever the text, and a fixed clause itself. `nil` while it's
    /// unticked, or ticked with no text, or a number's text that isn't a number.
    public var clause: String? {
        guard isTicked else { return nil }
        if let fixedClause { return fixedClause }
        let path = ValuePredicate.keyPath(keyPath)
        if isEventType { return "\(path) != nil" }
        if case .boolean(let flag) = value {
            return "\(path) \(comparison == .isNot ? "!=" : "==") \(flag ? "YES" : "NO")"
        }
        if case .inCollection(let name, _) = comparison { return "\(path) IN $\(name)" }
        guard valueProblem == nil else { return nil }
        let constant = if case .number = value { text } else { IndicatorValue.literal(text[...]) }
        return "\(path) \(comparison.symbol ?? "==") \(constant)"
    }

    /// What a ticked fact's text lacks, as "Type a value." or "Type a number.", or `nil` when it writes a clause.
    /// A Boolean, the event's type, "is in" and a fixed clause never lack one.
    public var valueProblem: String? {
        guard isTicked, !isEventType, fixedClause == nil else { return nil }
        switch (value, comparison) {
        case (.boolean, _), (_, .inCollection): return nil
        case _ where text.isEmpty: return "Type a value."
        case (.number, _) where Double(text)?.isFinite != true: return "Type a number."
        default: return nil
        }
    }

    /// Does it need a value typed? A ticked fact with no text, or a number's that isn't one, writes nothing.
    public var needsValue: Bool {
        valueProblem != nil
    }

    /// - Parameter comparison: A comparison.
    /// - Returns: The text it suggests for the value.
    private func suggestion(for comparison: Comparison) -> String {
        let written = switch value {
        case .string(let string), .number(let string): string
        case .boolean(let flag): flag ? "YES" : "NO"
        }
        let isPath = written.hasPrefix("/")
        switch comparison {
        case .beginsWith where isPath:
            return (written as NSString).deletingLastPathComponent.appendingFolderSlash
        case .endsWith where isPath:
            return "/" + (written as NSString).lastPathComponent
        case .contains:
            return ""
        case .anyUserLike:
            return Self.anyUserPattern(written) ?? written
        case .inCollection(let name, _):
            return "$" + name
        default:
            return written
        }
    }
}


// MARK: - Offers
extension IndicatorFact {
    /// - Parameter path: A path.
    /// - Returns: It as a `LIKE` pattern for any user's home folder, `/Users/alice/x` as `/Users/*/x`, with `*`, `?`
    ///   and `\` after the folder escaped. `nil` for a path not under a user's home folder, `/Users/Shared` included.
    static func anyUserPattern(_ path: String) -> String? {
        let parts = path.split(separator: "/", maxSplits: 2, omittingEmptySubsequences: false)
        guard parts.count == 3, parts[0].isEmpty, parts[1] == "Users" else { return nil }
        let rest = parts[2].split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
        guard rest.count == 2, !rest[0].isEmpty, rest[0] != "Shared", !rest[1].isEmpty else { return nil }
        let escaped = rest[1].reduce(into: "") { text, character in
            if "*?\\".contains(character) { text.append("\\") }
            text.append(character)
        }
        return "/Users/*/" + escaped
    }

    /// The comparisons a value offers: is, is not, begins with, ends with and contains for a string, is for any user
    /// for a path in a home folder, then the collections that hold it. A number's are is, is not, less than and
    /// greater than, and a Boolean's are is and is not.
    ///
    /// - Parameters:
    ///   - value: The value.
    ///   - keyPath: Its key path, which a collection is checked with.
    ///   - collections: The Mac's collections.
    /// - Returns: The comparisons, in their popup's order.
    static func comparisons(for value: Value, keyPath: String,
                            collections: IndicatorFactCollections) -> [Comparison] {
        switch value {
        case .boolean:
            return [.is, .isNot]
        case .number:
            return [.is, .isNot, .lessThan, .greaterThan]
        case .string(let string):
            let home: [Comparison] = anyUserPattern(string) == nil ? [] : [.anyUserLike]
            let held = collections.holding(string, keyPath: keyPath).map {
                Comparison.inCollection(name: $0.name, title: $0.title)
            }
            return [.is, .isNot, .beginsWith, .endsWith, .contains] + home + held
        }
    }
}


private extension String {
    /// The folder with one slash at its end.
    var appendingFolderSlash: String {
        hasSuffix("/") ? self : self + "/"
    }
}
