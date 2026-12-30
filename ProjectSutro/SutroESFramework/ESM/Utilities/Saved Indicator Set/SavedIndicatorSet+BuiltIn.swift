//
//  SavedIndicatorSet+BuiltIn.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/16/26.
//

import Foundation


// MARK: - The pack's collections
/// The shipped indicators' pack can carry collections (``IndicatorBaseline/collections``). They're built in: a Mac has
/// them while it has the pack, they aren't saved with the set, and they don't count toward the Mac's own limit. A
/// Mac's own collection with the name of one stays, and the pack's is left out, so every indicator that names it runs
/// as its expanded predicate (``SavedIndicators/settleShipped()``).
extension SavedIndicatorSet {
    /// What the set's predicates can name: the Mac's own collections and the pack's. Call on ``queue``.
    ///
    /// - Parameter set: The set, as saved.
    /// - Returns: The collections to compile and check its indicators with.
    func available(for set: SavedIndicators) -> IndicatorCollections {
        set.collections.including(builtIn: baseline.collections, unreadable: set.unreadableCollectionNames)
    }

    /// The shipped indicators as this Mac can run them, which a reply lists as its baseline: each one that names a
    /// collection the Mac's own has the name of is its expanded predicate. Call on ``queue``.
    var settledDefaults: [Indicator] {
        baseline.indicators(avoiding: Set(saved.collections.names + saved.unreadableCollectionNames))
    }
}
