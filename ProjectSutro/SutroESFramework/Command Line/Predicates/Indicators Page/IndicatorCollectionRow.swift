//
//  IndicatorCollectionRow.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - The Collections page's rows
/// A collection as the Collections page lists it: its name, what it holds and how many entries it has, and how many
/// indicators use it. The page lists them in name order, those a search finds while searching.
public struct IndicatorCollectionRow: Identifiable, Hashable {
    /// The collection.
    public let collection: IndicatorCollection
    /// How many indicators use it.
    public let useCount: Int
    /// Is it one of the indicators pack's, built in? A Mac can't change it.
    public var isBuiltIn = false
    /// Is it built in, and has this Mac a collection of its own with its name? The Mac's is used, so no indicator
    /// uses this one.
    public var isConflicting = false

    public var id: String { collection.name }

    /// What it holds and how many entries, such as "Paths, 6 entries".
    public var summary: String {
        let count = collection.entries.count
        return "\(collection.holds.title), \(IndicatorCollection.grouped(count)) \(count == 1 ? "entry" : "entries")"
    }

    /// How many indicators use it, such as "Used by 2", or "Unused".
    public var usage: String {
        if isConflicting { return "Conflicting" }
        return useCount == 0 ? "Unused" : "Used by \(useCount)"
    }

    /// What the page says for a built in collection that has the name of one of this Mac's, as its help.
    public static let conflictHelp = "This Mac has its own collection with this name, which is used instead."

    /// The rows of the collections the indicators pack carries, which the page lists apart from the Mac's own.
    ///
    /// - Parameters:
    ///   - set: The Mac's indicators and collections.
    ///   - search: What's typed in the search field, or "".
    ///   - useCounts: How many indicators use each of the pack's collections (``IndicatorSet/builtInUseCounts``),
    ///     counted once by the caller, or `nil` to count them here.
    /// - Returns: A row for each built in collection the search finds, in name order. A collection that a Mac's own has
    ///   the name of is a conflict and is used by none.
    public static func builtInRows(of set: IndicatorSet, search: String = "",
                                   useCounts: [String: Int]? = nil) -> [IndicatorCollectionRow] {
        let conflicts = Set(set.conflicts)
        let counts = useCounts ?? set.builtInUseCounts
        return set.builtIn.all.filter { $0.matches(search: search) }.map { collection in
            var row = IndicatorCollectionRow(collection: collection, useCount: counts[collection.name] ?? 0)
            row.isBuiltIn = true
            row.isConflicting = conflicts.contains(collection.name)
            return row
        }
    }

    /// The rows the page lists.
    ///
    /// - Parameters:
    ///   - set: The Mac's indicators and collections.
    ///   - search: What's typed in the search field, or "".
    ///   - useCounts: How many indicators use each collection (``IndicatorSet/useCounts``), counted once by the
    ///     caller, or `nil` to count them here.
    /// - Returns: A row for each collection the search finds, every one while nothing is searched for, in name order.
    public static func rows(of set: IndicatorSet, search: String = "",
                            useCounts: [String: Int]? = nil) -> [IndicatorCollectionRow] {
        let counts = useCounts ?? set.useCounts
        return set.collections.all.filter { $0.matches(search: search) }.map { collection in
            IndicatorCollectionRow(collection: collection, useCount: counts[collection.name] ?? 0)
        }
    }

    /// The names of the saved collections the Security Extension can't read that the page lists.
    ///
    /// - Parameters:
    ///   - names: Their names, in any order.
    ///   - search: What's typed in the search field, or "".
    /// - Returns: The names the search finds, every one while nothing is searched for, once each in name order.
    public static func unreadable(_ names: [String], search: String = "") -> [String] {
        Set(names).sorted().filter { IndicatorCollection.matches(search: search, in: [$0, "$" + $0]) }
    }

    /// The Collections row's count: how many collections the page lists, the Mac's own, readable or not, and those
    /// the indicators pack carries, or while searching the Collections page, how many the search finds.
    ///
    /// - Parameters:
    ///   - set: The Mac's indicators and collections.
    ///   - unreadable: The names of the saved collections the Security Extension can't read.
    ///   - search: What's typed in the search field on the Collections page, or "".
    /// - Returns: The count. Only a search looks at each collection.
    public static func count(of set: IndicatorSet, unreadable: [String], search: String = "") -> String {
        guard IndicatorScope.isSearch(search) else {
            return "\(set.collections.count + Set(unreadable).count + set.builtIn.count)"
        }
        let found = (set.collections.all + set.builtIn.all).filter { $0.matches(search: search) }.count
        return "\(found + Self.unreadable(unreadable, search: search).count)"
    }

    /// How many of the collections indicators use, as the page's top line says it. The collections the Security
    /// Extension can't read are counted, and none of them is in use as far as Settings can tell.
    ///
    /// - Parameters:
    ///   - set: The Mac's indicators and collections.
    ///   - unreadable: The names of the saved collections the Security Extension can't read.
    ///   - useCounts: How many indicators use each collection (``IndicatorSet/useCounts``), counted once by the
    ///     caller, or `nil` to count them here.
    /// - Returns: Such as "2 of 4 collections in use", or "No collections" when there are none.
    public static func summary(of set: IndicatorSet, unreadable: [String] = [],
                               useCounts: [String: Int]? = nil) -> String {
        let total = set.collections.count + Set(unreadable).count
        guard total > 0 else { return "No collections" }
        let used = (useCounts ?? set.useCounts).values.filter { $0 > 0 }.count
        return "\(used) of \(total) \(total == 1 ? "collection" : "collections") in use"
    }

    /// The Collections page's top line: how many of the Mac's own collections are in use, then how many the
    /// indicators pack carries. With none of the Mac's it says only what the pack carries.
    ///
    /// - Parameters:
    ///   - set: The Mac's indicators and collections.
    ///   - unreadable: The names of the saved collections the Security Extension can't read.
    ///   - useCounts: How many indicators use each of the Mac's collections, counted once by the caller, or `nil` to
    ///     count them here.
    /// - Returns: Such as "2 of 4 collections in use, 22 from the indicators pack", "22 from the indicators pack",
    ///   or "No collections" when there are none at all.
    public static func pageSummary(of set: IndicatorSet, unreadable: [String] = [],
                                   useCounts: [String: Int]? = nil) -> String {
        let own = summary(of: set, unreadable: unreadable, useCounts: useCounts)
        guard set.builtIn.count > 0 else { return own }
        let carried = "\(IndicatorCollection.grouped(set.builtIn.count)) from the indicators pack"
        return set.collections.count + Set(unreadable).count == 0 ? carried : "\(own), \(carried)"
    }

    /// What the page says when it lists nothing.
    ///
    /// - Parameters:
    ///   - rows: The rows listed.
    ///   - unreadable: The unreadable collections' names listed.
    ///   - search: What's typed in the search field, or "".
    ///   - builtIn: The rows of the indicators pack's collections listed.
    /// - Returns: Why there are none, or `nil` when there are some.
    public static func emptyText(_ rows: [IndicatorCollectionRow], unreadable: [String], search: String,
                                 builtIn: [IndicatorCollectionRow] = []) -> String? {
        guard rows.isEmpty, unreadable.isEmpty, builtIn.isEmpty else { return nil }
        if IndicatorScope.isSearch(search) { return "No collections match." }
        return "A collection is a named set of values that an indicator's predicate tests with key_path IN $name."
    }
}


// MARK: - Searching collections
public extension IndicatorCollection {
    /// Does a search find it? Each word must be in its name, with or without `$`, its description, what it holds,
    /// or one of its entries' values, ignoring case, as a search finds an indicator.
    ///
    /// - Parameter search: What's typed in the search field, or "", which finds every one.
    /// - Returns: Whether it's listed.
    func matches(search: String) -> Bool {
        Self.matches(search: search, in: [name, "$" + name, description, holds.title] + entries.map(\.value))
    }

    /// - Parameters:
    ///   - search: What's typed in the search field.
    ///   - fields: What it searches.
    /// - Returns: Is every word of the search in one of the fields?
    internal static func matches(search: String, in fields: [String]) -> Bool {
        search.split(whereSeparator: \.isWhitespace).allSatisfy { word in
            fields.contains { $0.localizedStandardContains(word) }
        }
    }
}
