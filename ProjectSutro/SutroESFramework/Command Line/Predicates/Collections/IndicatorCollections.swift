//
//  IndicatorCollections.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - A Mac's collections
/// Every collection a Mac's indicators can use, by name: at most ``maxCount``, each name once. It's written as an
/// array in name order, and every indicator's predicates are expanded with it before anything compiles or matches them
/// (``expanded(_:)``).
public struct IndicatorCollections: Codable, Hashable, Sendable {
    /// The most collections a Mac has.
    public static let maxCount = 256
    /// The first release whose Security Extension keeps collections and expands their uses.
    public static let since = ReleaseVersion(3, 4, 0)

    /// Why a set of collections can't be made.
    public enum Problem: Error, Hashable, CustomStringConvertible {
        /// More collections than ``IndicatorCollections/maxCount``.
        case tooMany(Int)
        /// Two collections with one name.
        case sameName(String)

        /// The reason, as Settings and `macmonitor indicators` show it.
        public var description: String {
            switch self {
            case .tooMany(let count):
                "A Mac has \(IndicatorCollections.maxCount) collections at most, not \(count)."
            case .sameName(let name):
                "Two collections are named \(name)."
            }
        }
    }

    /// The collections, by name.
    private var byName: [String: IndicatorCollection]

    /// No collections.
    public init() {
        byName = [:]
    }

    /// - Parameter collections: The collections, in any order.
    /// - Throws: ``Problem`` for more than ``maxCount`` of them, or two with one name.
    public init(_ collections: [IndicatorCollection]) throws(Problem) {
        guard collections.count <= Self.maxCount else { throw .tooMany(collections.count) }
        byName = [:]
        for collection in collections {
            guard byName.updateValue(collection, forKey: collection.name) == nil else {
                throw .sameName(collection.name)
            }
        }
    }

    /// The collections of a Mac and of its indicator pack together, which no limit applies to: the first of each
    /// name.
    ///
    /// - Parameter collections: The collections, in order.
    init(merging collections: [IndicatorCollection]) {
        byName = Dictionary(collections.map { ($0.name, $0) }) { first, _ in first }
    }

    /// Every collection, in name order.
    public var all: [IndicatorCollection] {
        byName.values.sorted { $0.name < $1.name }
    }

    /// Every collection's name, in order, which the predicate editor colors and completes after `IN $`.
    public var names: [String] { byName.keys.sorted() }

    /// How many there are.
    public var count: Int { byName.count }

    /// Are there none?
    public var isEmpty: Bool { byName.isEmpty }

    /// - Parameter name: A collection's name, without `$`.
    /// - Returns: The collection of that name, or `nil` for none.
    public subscript(name: String) -> IndicatorCollection? {
        byName[name]
    }

    /// Add a collection, or replace the one of its name.
    ///
    /// - Parameter collection: The collection.
    /// - Throws: ``Problem/tooMany(_:)`` when it's new and the set already has ``maxCount``.
    public mutating func set(_ collection: IndicatorCollection) throws(Problem) {
        guard byName[collection.name] != nil || byName.count < Self.maxCount else { throw .tooMany(byName.count + 1) }
        byName[collection.name] = collection
    }

    /// Take a collection out.
    ///
    /// - Parameter name: Its name.
    /// - Returns: The collection, or `nil` when there's none of that name.
    @discardableResult
    public mutating func remove(named name: String) -> IndicatorCollection? {
        byName.removeValue(forKey: name)
    }

    /// Why one of them can't be used, or `nil` when every one can, with the collection's name
    /// (``IndicatorCollection/problem``).
    public var problem: String? {
        all.lazy.compactMap { collection in collection.problem.map { "The collection \(collection.name): \($0)" } }
            .first
    }

    /// Decode a set written as an array.
    ///
    /// - Parameter decoder: The decoder.
    /// - Throws: When a collection doesn't decode, or the array has more than ``maxCount`` or a name twice.
    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let collections = try container.decode([IndicatorCollection].self)
        do throws(Problem) {
            self = try Self(collections)
        } catch {
            throw DecodingError.dataCorruptedError(in: container, debugDescription: error.description)
        }
    }

    /// Write it as an array in name order.
    ///
    /// - Parameter encoder: The encoder.
    /// - Throws: The encoder's error.
    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(all)
    }
}


// MARK: - Built in collections
public extension IndicatorCollections {
    /// What a Mac's predicates can name: its own collections and those of its indicator pack. The pack's are built
    /// in, so they don't count toward ``maxCount``. A Mac's own collection with a pack collection's name stays, and
    /// the pack's isn't there (``conflicts(with:unreadable:)``).
    ///
    /// - Parameters:
    ///   - builtIn: The indicator pack's collections.
    ///   - unreadable: The names of the Mac's saved collections it can't read, which keep their names too.
    /// - Returns: The collections a predicate can name.
    func including(builtIn: IndicatorCollections, unreadable: [String] = []) -> IndicatorCollections {
        guard !builtIn.isEmpty else { return self }
        let kept = Set(unreadable)
        return IndicatorCollections(merging: all + builtIn.all.filter { !kept.contains($0.name) })
    }

    /// The pack's collections that have the name of one of the Mac's own.
    ///
    /// - Parameters:
    ///   - builtIn: The indicator pack's collections.
    ///   - unreadable: The names of the Mac's saved collections it can't read.
    /// - Returns: Their names, in name order.
    func conflicts(with builtIn: IndicatorCollections, unreadable: [String] = []) -> [String] {
        let kept = Set(unreadable)
        return builtIn.names.filter { byName[$0] != nil || kept.contains($0) }
    }
}


// MARK: - Comparing sets
public extension IndicatorCollections {
    /// Is it the same set as another, each collection identical (``IndicatorCollection/isIdentical(to:)``)? What
    /// decides whether a change to the Mac's collections saves and compiles anything.
    ///
    /// - Parameter other: Another set.
    /// - Returns: Whether both have the same names, each with an identical collection.
    func isIdentical(to other: IndicatorCollections) -> Bool {
        count == other.count && byName.allSatisfy { name, collection in
            other[name].map(collection.isIdentical) ?? false
        }
    }

    /// What changed from an earlier set, by name, each list in name order: the collections only this one has, those
    /// both have but not identical, and those only the earlier one has.
    ///
    /// - Parameter old: The earlier set.
    /// - Returns: The names added, changed and removed.
    func changes(from old: IndicatorCollections) -> (added: [String], changed: [String], removed: [String]) {
        let added = all.map(\.name).filter { old[$0] == nil }
        let changed = all.filter { collection in old[collection.name].map { !collection.isIdentical(to: $0) } ?? false }
        return (added, changed.map(\.name), old.all.map(\.name).filter { byName[$0] == nil })
    }
}


// MARK: - Collections in use
public extension IndicatorCollections {
    /// The collections some indicators' predicates name, as an export carries them with the indicators
    /// (``Indicator/Rule/collectionNames``). A name the set has no collection of is left out.
    ///
    /// - Parameter indicators: The indicators.
    /// - Returns: The collections, in name order.
    func used(by indicators: [Indicator]) -> [IndicatorCollection] {
        Set(indicators.flatMap(\.rule.collectionNames)).sorted().compactMap { byName[$0] }
    }
}


// MARK: - Comparing collections
public extension IndicatorCollection {
    /// Is it the same collection as another, each value byte for byte? `String`'s `==`, which this type's is made of,
    /// takes canonically equal spellings as one, where the comparisons a value expands to compare bytes.
    ///
    /// - Parameter other: Another collection.
    /// - Returns: Whether they're equal and each entry's value is the same UTF-8.
    func isIdentical(to other: IndicatorCollection) -> Bool {
        self == other && zip(entries, other.entries).allSatisfy { $0.value.utf8.elementsEqual($1.value.utf8) }
    }
}
