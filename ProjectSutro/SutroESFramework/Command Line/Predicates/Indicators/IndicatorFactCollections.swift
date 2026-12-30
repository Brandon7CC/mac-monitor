//
//  IndicatorFactCollections.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/11/26.
//

import Foundation


// MARK: - Collections a fact's value is in
/// The Mac's collections as Start from an Event checks a fact's value against them, for its "is in" comparisons. Only
/// a collection whose values are the kind the fact holds is checked (``fits(_:keyPath:)``), and each key path and
/// value is checked once for as long as the picker keeps it. It's used on one thread at a time.
public final class IndicatorFactCollections {
    /// The Mac's collections.
    public let collections: IndicatorCollections
    /// The collections found for each key path and value.
    private var found: [String: [(name: String, title: String)]] = [:]

    /// - Parameter collections: The Mac's collections.
    public init(_ collections: IndicatorCollections) {
        self.collections = collections
    }

    /// The collections a value is in, by what `<keyPath> IN $name` finds on a record holding only that value.
    /// A collection whose use doesn't expand, parse or evaluate is skipped.
    ///
    /// - Parameters:
    ///   - value: The value.
    ///   - keyPath: Its key path.
    /// - Returns: Each collection's name and title, such as "Download tool names", in name order.
    public func holding(_ value: String, keyPath: String) -> [(name: String, title: String)] {
        let key = keyPath + "\n" + value
        if let known = found[key] { return known }
        let keys = keyPath.split(separator: ".").map(String.init)
        guard let last = keys.last else { return [] }
        let record = keys.dropLast().reversed().reduce([last: value] as NSDictionary) { inner, key in
            [key: inner] as NSDictionary
        }
        let path = ValuePredicate.keyPath(keyPath)
        let fitting = collections.all.filter { Self.fits($0.holds, keyPath: keyPath) }
        let held = fitting.compactMap { collection -> (name: String, title: String)? in
            guard let expanded = try? collections.expanded("\(path) IN $\(collection.name)"),
                  !PredicateText.endsInsideQuote(expanded),
                  let predicate = try? PredicateBridge.predicate(withFormat: expanded),
                  (try? PredicateBridge.evaluate(predicate, with: record, variables: nil)) == true else { return nil }
            return (collection.name, IndicatorFactCatalog.humanized(collection.name))
        }
        found[key] = held
        return held
    }

    /// Could a collection of a kind hold the value at a key path? A command line, a host and a file type are only in
    /// collections of their own kind. Any other value, such as a path, a name or a signing ID, is only in collections
    /// of paths or processes. A collection of other values may hold any.
    ///
    /// - Parameters:
    ///   - holds: What a collection's values are.
    ///   - keyPath: A fact's key path.
    /// - Returns: Whether it's checked.
    static func fits(_ holds: IndicatorCollection.Holds, keyPath: String) -> Bool {
        let kind: IndicatorCollection.Holds? = switch keyPath.split(separator: ".").last {
        case "command_line", "command_lines": .commandLines
        case "remote_hostname": .hosts
        case "file_type", "mach_o_type": .fileTypes
        default: nil
        }
        return holds == .other || kind.map { $0 == holds } ?? [.paths, .processes].contains(holds)
    }
}
