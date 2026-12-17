//
//  IndicatorSet.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - Indicators with their collections
/// A Mac's indicators and the collections their predicates name, as one value: what every reader that matches them
/// takes, so none can match one set's indicators with another set's collections. Mac Monitor's matchers
/// (``IndicatorMatcher``, ``EventIndicatorMatcher``, ``RecordIndicators``), the Filters sheet's list
/// (``IndicatorSelection/offered(_:)``), a search's narrowing and the field filters' conflicts
/// (``FieldFilter/conflicts(of:with:)``) each expand an indicator's uses of collections to read its rule
/// (``Indicator/expanded(with:)``). What they show is the indicator itself, so a card, Event Facts and a copy say
/// `$name` as it was written.
public struct IndicatorSet: Hashable {
    /// The indicators, in Settings' order.
    public var indicators: [Indicator]
    /// The Mac's own collections, which its predicates can name and Settings lists, edits and exports.
    public var collections: IndicatorCollections
    /// The collections its indicator pack carries, which are built in: a Mac can't change them, and they aren't
    /// counted or exported as its own (``IndicatorBaseline/collections``).
    public var builtIn: IndicatorCollections
    /// The names of the Mac's saved collections the Security Extension can't read, kept as they were saved. They keep
    /// their names, so the pack's collection of one is left out too.
    public var unreadable: [String]

    /// - Parameters:
    ///   - indicators: The indicators, in order.
    ///   - collections: The collections they can name: the Mac's, or none for indicators that can't name one, such
    ///     as Mac Monitor's built-in marks.
    ///   - builtIn: The collections of the indicator pack, which they can name too.
    ///   - unreadable: The names of the Mac's saved collections the Security Extension can't read.
    public init(_ indicators: [Indicator], collections: IndicatorCollections,
                builtIn: IndicatorCollections = IndicatorCollections(), unreadable: [String] = []) {
        (self.indicators, self.collections, self.builtIn) = (indicators, collections, builtIn)
        self.unreadable = unreadable
    }

    /// No indicators, and no collections.
    public init() {
        self.init([], collections: IndicatorCollections())
    }

    /// The set a Security Extension's reply lists. One older than 3.4 lists no collections.
    ///
    /// - Parameter reply: The reply.
    public init(_ reply: IndicatorReply) {
        self.init(reply.indicators, collections: IndicatorCollections(keeping: reply.collections ?? []),
                  builtIn: IndicatorCollections(keeping: reply.builtInCollections ?? []),
                  unreadable: reply.unreadableCollections ?? [])
    }

    /// What its predicates can name: the Mac's own collections and, where the Mac has none of the name, the pack's.
    /// Every reader that expands or checks an indicator's predicate takes this (``Indicator/problem(with:)``).
    public var available: IndicatorCollections {
        collections.including(builtIn: builtIn, unreadable: unreadable)
    }

    /// The names of the pack's collections that a collection of the Mac's has the name of. The Mac's is used, and
    /// the indicators that name the pack's run as their expanded predicates.
    public var conflicts: [String] {
        collections.conflicts(with: builtIn, unreadable: unreadable)
    }

    /// Is it the same set as another, each indicator and each collection byte for byte?
    ///
    /// - Parameter other: Another set.
    /// - Returns: Whether both have identical indicators, in the same order, and identical collections, the pack's
    ///   too.
    public func isIdentical(to other: IndicatorSet) -> Bool {
        indicators.isIdentical(to: other.indicators) && collections.isIdentical(to: other.collections)
            && builtIn.isIdentical(to: other.builtIn) && unreadable == other.unreadable
    }
}


// MARK: - Collections in use
public extension IndicatorSet {
    /// The indicators whose predicates name a collection (``Indicator/Rule/collectionNames``): what a collection is
    /// used by, which can't be removed or renamed while there are any.
    ///
    /// - Parameter name: The collection's name, without `$`.
    /// - Returns: The indicators, in order.
    func users(of name: String) -> [Indicator] {
        indicators.filter { $0.rule.collectionNames.contains(name) }
    }

    /// How many indicators name each of the collections, by its name: 0 for one none names. A name no collection
    /// has isn't counted.
    var useCounts: [String: Int] {
        var counts = Dictionary(uniqueKeysWithValues: collections.names.map { ($0, 0) })
        for name in indicators.flatMap(\.rule.collectionNames) where counts[name] != nil { counts[name]! += 1 }
        return counts
    }

    /// How many indicators name each of the pack's collections, by its name: 0 for one none names. A conflicting
    /// collection is counted by the indicators that name it all the same.
    var builtInUseCounts: [String: Int] {
        var counts = Dictionary(uniqueKeysWithValues: builtIn.names.map { ($0, 0) })
        for name in indicators.flatMap(\.rule.collectionNames) where counts[name] != nil { counts[name]! += 1 }
        return counts
    }
}


// MARK: - Exporting
public extension IndicatorSet {
    /// Indicators as a file of them carries them. The pack's collections are built in and aren't the Mac's to export,
    /// so an indicator that names one is written with its uses expanded, whole, as a Mac without that pack reads it.
    /// The rest are written as they are, with the Mac's own collections they use.
    ///
    /// - Parameter listed: The indicators to export.
    /// - Returns: The indicators as written, and the Mac's collections they use, in name order.
    func exported(_ listed: [Indicator]) -> (indicators: [Indicator], collections: [IndicatorCollection]) {
        let builtInNames = Set(builtIn.names).subtracting(conflicts)
        let available = self.available
        let written = listed.map { indicator -> Indicator in
            guard !builtInNames.isDisjoint(with: indicator.rule.collectionNames),
                  let rule = try? indicator.rule.expanded(with: available) else { return indicator }
            var plain = indicator
            plain.rule = rule
            return plain
        }
        return (written, collections.used(by: written))
    }
}


// MARK: - What matching reads
extension IndicatorSet {
    /// The indicators that are on, each with the predicate this build matches each event with for it on its own
    /// (``Indicator/eventPredicate``), its uses of collections expanded. One whose uses can't be expanded is left
    /// out, as one whose predicate can't be read matches nothing.
    var enabledEventPredicates: [(indicator: Indicator, predicate: String)] {
        let available = self.available
        return indicators.filter(\.isEnabled).compactMap { indicator in
            guard let source = indicator.eventPredicate, let predicate = try? available.expanded(source) else {
                return nil
            }
            return (indicator, predicate)
        }
    }
}


extension IndicatorCollections {
    /// The collections a reply or a cache lists, as many as fit: the first of each name, up to
    /// ``IndicatorCollections/maxCount``. The Security Extension never sends more, so this only drops what a newer
    /// one might.
    ///
    /// - Parameter collections: The collections, in any order.
    init(keeping collections: [IndicatorCollection]) {
        self.init()
        for collection in collections where self[collection.name] == nil { try? set(collection) }
    }
}
