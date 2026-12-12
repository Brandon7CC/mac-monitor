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

    public var id: String { collection.name }

    /// What it holds and how many entries, such as "Paths, 6 entries".
    public var summary: String {
        let count = collection.entries.count
        return "\(collection.holds.title), \(IndicatorCollection.grouped(count)) \(count == 1 ? "entry" : "entries")"
    }

    /// How many indicators use it, such as "Used by 2", or "Unused".
    public var usage: String {
        useCount == 0 ? "Unused" : "Used by \(useCount)"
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

    /// The Collections row's count: how many collections there are, readable or not, or while searching the
    /// Collections page, how many the search finds.
    ///
    /// - Parameters:
    ///   - set: The Mac's indicators and collections.
    ///   - unreadable: The names of the saved collections the Security Extension can't read.
    ///   - search: What's typed in the search field on the Collections page, or "".
    /// - Returns: The count. Only a search looks at each collection.
    public static func count(of set: IndicatorSet, unreadable: [String], search: String = "") -> String {
        guard IndicatorScope.isSearch(search) else { return "\(set.collections.count + Set(unreadable).count)" }
        let found = set.collections.all.filter { $0.matches(search: search) }.count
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

    /// What the page says when it lists nothing.
    ///
    /// - Parameters:
    ///   - rows: The rows listed.
    ///   - unreadable: The unreadable collections' names listed.
    ///   - search: What's typed in the search field, or "".
    /// - Returns: Why there are none, or `nil` when there are some.
    public static func emptyText(_ rows: [IndicatorCollectionRow], unreadable: [String], search: String) -> String? {
        guard rows.isEmpty, unreadable.isEmpty else { return nil }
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
