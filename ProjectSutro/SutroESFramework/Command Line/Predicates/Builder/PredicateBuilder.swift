//
//  PredicateBuilder.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - Predicate builder
/// The indicator editor's predicate builder: `NSPredicateEditor` with Mac Monitor's row templates
/// (``templates(collections:)``). It's offered for a predicate only when its rows show it exactly, so the predicate
/// read back from the editor is the one the text parses to. ``refusal(of:)`` decides that, as the templates match
/// rows: a comparison, or `NOT` of one, is a row (``PredicateBuilderRow``), and `AND`, `OR` and any other `NOT` are
/// groups (``CompoundRowTemplate``). The builder writes the text only after an edit, from the editor's predicate
/// (``text(of:)``).
public enum PredicateBuilder {
    /// Why the builder can't show a predicate, as the editor's line under its Builder and Text switch says it.
    public struct Refusal: Error, Hashable, CustomStringConvertible {
        public let description: String

        /// - Parameter description: The reason, one short sentence.
        public init(_ description: String) {
            self.description = description
        }
    }

    /// Read a predicate's text as the indicator does, a boolean key path alone compared with `YES`, and check the
    /// builder shows it exactly.
    ///
    /// - Parameter text: A predicate.
    /// - Returns: Its predicate, or why the builder can't show it: it's empty, it doesn't parse, or a part of it has
    ///   no row (``refusal(of:)``).
    public static func read(_ text: String) -> Result<NSPredicate, Refusal> {
        guard !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            return .failure(Refusal("The builder doesn't show an empty predicate."))
        }
        /// `NSPredicate`'s scanner ends the process on some unclosed strings.
        guard !PredicateText.endsInsideQuote(text),
              let predicate = try? PredicateBridge.predicate(withFormat: PredicateText.comparingBooleans(text)) else {
            return .failure(Refusal("The builder needs a predicate that parses."))
        }
        return refusal(of: predicate).map { .failure($0) } ?? .success(predicate)
    }

    /// Why the builder can't show a predicate exactly, as its templates match it. A comparison, or `NOT` of one with
    /// an operator such as `does not contain`, is a row. `AND` and `OR` are groups of any number of rows. Any other
    /// `NOT` is a None group of its one predicate, or of an `OR`'s predicates.
    ///
    /// - Parameter predicate: A parsed predicate.
    /// - Returns: The first reason found, or `nil` when the builder shows it exactly.
    public static func refusal(of predicate: NSPredicate) -> Refusal? {
        switch predicate {
        case let comparison as NSComparisonPredicate:
            return rowRefusal(comparison)
        case let compound as NSCompoundPredicate:
            let parts = compound.subpredicates.compactMap { $0 as? NSPredicate }
            guard compound.compoundPredicateType == .not else {
                return parts.isEmpty ? Refusal("The builder can't show an empty group.")
                    : parts.lazy.compactMap(refusal).first
            }
            guard rowRefusal(compound) != nil else { return nil }
            /// A None group of an `OR` of one predicate reads back as `NOT` of that predicate alone.
            if let or = parts.first as? NSCompoundPredicate, or.compoundPredicateType == .or,
               or.subpredicates.count == 1 {
                return Refusal("The builder can't show NOT of an OR of one predicate.")
            }
            return parts.first.flatMap(refusal)
        default:
            return Refusal("The builder can't show \(predicate.predicateFormat).")
        }
    }

    /// - Parameter predicate: A comparison, or `NOT` of anything.
    /// - Returns: Why it isn't one row, or `nil` when it is.
    private static func rowRefusal(_ predicate: NSPredicate) -> Refusal? {
        do {
            _ = try PredicateBuilderRow(predicate)
            return nil
        } catch {
            return error
        }
    }
}


// MARK: - Writing text
public extension PredicateBuilder {
    /// The text of the editor's predicate, written after an edit. A row not filled in yet, and a group left with no
    /// rows, are left out until they're filled in. `YES` and `NO` stay words, where `predicateFormat` writes 1 and 0.
    ///
    /// - Parameter predicate: The editor's predicate, or `nil` with no rows.
    /// - Returns: The text, which parses back to the same predicate, or "" when nothing is filled in. A group right
    ///   inside another of its kind is the exception: parsing joins `AND` in `AND`, and drops `NOT` of `NOT`.
    static func text(of predicate: NSPredicate?) -> String {
        predicate.flatMap(filled).map(format) ?? ""
    }

    /// - Parameter predicate: The editor's predicate.
    /// - Returns: It without rows that aren't filled in yet (``PredicateBuilderRow/isBlank(_:)``) and groups they
    ///   leave empty, or `nil` when that's all of it. An All or Any group of one is that one, as no text parses to the
    ///   group, so a blank row added beside a row changes nothing.
    static func filled(_ predicate: NSPredicate) -> NSPredicate? {
        if let comparison = predicate as? NSComparisonPredicate {
            return PredicateBuilderRow.isBlank(comparison) ? nil : comparison
        }
        guard let compound = predicate as? NSCompoundPredicate else { return predicate }
        let parts = compound.subpredicates.compactMap { ($0 as? NSPredicate).flatMap(filled) }
        guard !parts.isEmpty else { return nil }
        if parts.count == 1, compound.compoundPredicateType != .not { return parts[0] }
        return NSCompoundPredicate(type: compound.compoundPredicateType, subpredicates: parts)
    }

    /// - Parameter predicate: A predicate with every row filled in.
    /// - Returns: Its text. An `AND` or `OR` inside another group is in parentheses, as is any group inside `NOT`,
    ///   which binds tighter than both.
    private static func format(_ predicate: NSPredicate) -> String {
        guard let compound = predicate as? NSCompoundPredicate else { return comparisonFormat(predicate) }
        let isNot = compound.compoundPredicateType == .not
        let parts = compound.subpredicates.compactMap { $0 as? NSPredicate }.map { part in
            let type = (part as? NSCompoundPredicate)?.compoundPredicateType
            return type == nil || (type == .not && !isNot) ? format(part) : "(\(format(part)))"
        }
        switch compound.compoundPredicateType {
        case .not: return "NOT " + (parts.first ?? "")
        case .or: return parts.joined(separator: " OR ")
        default: return parts.joined(separator: " AND ")
        }
    }

    /// - Parameter predicate: A comparison.
    /// - Returns: `predicateFormat`, with `YES` or `NO` for a boolean constant on the right, and each control
    ///   character in a string escaped (``escapingControls(_:)``).
    private static func comparisonFormat(_ predicate: NSPredicate) -> String {
        let format = escapingControls(predicate.predicateFormat)
        guard let comparison = predicate as? NSComparisonPredicate,
              comparison.rightExpression.expressionType == .constantValue,
              let number = comparison.rightExpression.constantValue as? NSNumber,
              CFGetTypeID(number) == CFBooleanGetTypeID(), format.hasSuffix(" " + number.stringValue) else {
            return format
        }
        return String(format.dropLast(number.stringValue.count)) + (number.boolValue ? "YES" : "NO")
    }

    /// `predicateFormat` escapes a string's quotes and backslashes but writes its control characters as they are,
    /// and a newline in a string doesn't parse. Only a string holds them, so each is escaped wherever it is.
    ///
    /// - Parameter format: A comparison's `predicateFormat`.
    /// - Returns: It with `\n`, `\r` and `\t` for those, and `\u` and four hex digits for the other control
    ///   characters.
    private static func escapingControls(_ format: String) -> String {
        guard format.unicodeScalars.contains(where: { $0.properties.generalCategory == .control }) else {
            return format
        }
        return format.unicodeScalars.map { scalar -> String in
            guard scalar.properties.generalCategory == .control else { return String(scalar) }
            return ["\n": "\\n", "\r": "\\r", "\t": "\\t"][Character(scalar)]
                ?? String(format: "\\u%04x", scalar.value)
        }.joined()
    }
}
