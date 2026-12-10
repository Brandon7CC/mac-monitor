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
    /// The collections their predicates can name.
    public var collections: IndicatorCollections

    /// - Parameters:
    ///   - indicators: The indicators, in order.
    ///   - collections: The collections they can name: the Mac's, or none for indicators that can't name one, such
    ///     as Mac Monitor's built-in marks.
    public init(_ indicators: [Indicator], collections: IndicatorCollections) {
        (self.indicators, self.collections) = (indicators, collections)
    }

    /// No indicators, and no collections.
    public init() {
        self.init([], collections: IndicatorCollections())
    }

    /// The set a Security Extension's reply lists. One older than 3.4 lists no collections.
    ///
    /// - Parameter reply: The reply.
    public init(_ reply: IndicatorReply) {
        self.init(reply.indicators, collections: IndicatorCollections(keeping: reply.collections ?? []))
    }

    /// Is it the same set as another, each indicator and each collection byte for byte?
    ///
    /// - Parameter other: Another set.
    /// - Returns: Whether both have identical indicators, in the same order, and identical collections.
    public func isIdentical(to other: IndicatorSet) -> Bool {
        indicators.isIdentical(to: other.indicators) && collections.isIdentical(to: other.collections)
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
}


// MARK: - What matching reads
extension IndicatorSet {
    /// The indicators that are on, each with the predicate this build matches each event with for it on its own
    /// (``Indicator/eventPredicate``), its uses of collections expanded. One whose uses can't be expanded is left
    /// out, as one whose predicate can't be read matches nothing.
    var enabledEventPredicates: [(indicator: Indicator, predicate: String)] {
        indicators.filter(\.isEnabled).compactMap { indicator in
            guard let source = indicator.eventPredicate, let predicate = try? collections.expanded(source) else {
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
