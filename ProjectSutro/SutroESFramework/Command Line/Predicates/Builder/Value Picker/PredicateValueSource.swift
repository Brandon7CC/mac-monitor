//
//  PredicateValueSource.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/15/26.
//

import Foundation


// MARK: - Value source
/// What a builder's value picker offers from outside the builder: the Mac's collections, a fitting one of which a set
/// row can become, and the values the trace has at a key path. The app sets it on the editor
/// (``PredicateBuilderEditor/valueSource``).
public struct PredicateValueSource {
    /// The Mac's collections.
    public var collections: IndicatorCollections
    /// The values the trace has at a key path, the most common first, or `nil` when there's no trace or the key path's
    /// values can't be counted (``SeenValues``).
    public var seen: (String) async -> [SeenValues.Value]?

    /// - Parameters:
    ///   - collections: The Mac's collections.
    ///   - seen: The values the trace has at a key path, or `nil`.
    public init(collections: IndicatorCollections, seen: @escaping (String) async -> [SeenValues.Value]?) {
        (self.collections, self.seen) = (collections, seen)
    }

    /// - Parameter keyPath: A text key path.
    /// - Returns: The collections whose kind of values the key path holds
    ///   (``IndicatorFactCollections/fits(_:keyPath:)``), each with its name, its title and how many entries it has,
    ///   in name order.
    func collections(fitting keyPath: String) -> [(name: String, title: String, count: Int)] {
        collections.all.filter { IndicatorFactCollections.fits($0.holds, keyPath: keyPath) }
            .map { ($0.name, IndicatorFactCatalog.humanized($0.name), $0.entries.count) }
            .sorted { $0.name < $1.name }
    }
}
