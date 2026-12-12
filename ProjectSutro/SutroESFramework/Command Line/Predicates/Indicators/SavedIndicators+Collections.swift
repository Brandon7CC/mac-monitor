//
//  SavedIndicators+Collections.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - Saved collections
/// A collection is saved as an entry of `saved.entries`, of its own kind, so the file's version doesn't change:
///
/// ```json
/// { "kind": "collection", "collection": { "name": "launch_folders", "description": "", "holds": "paths",
///   "caseInsensitive": false, "entries": [ { "kind": "subpath", "value": "/Library/LaunchAgents" } ] } }
/// ```
///
/// Mac Monitor 3.1 to 3.3 read such an entry as an indicator of a kind they don't know, keep it as it was saved and
/// write it back after the rest, so going back to one loses nothing. There only the indicators that use a collection
/// stop running.
extension SavedIndicators {
    /// The `kind` of a collection's entry.
    static let collectionKind = "collection"
    /// An entry's keys. Each name is only here, so renaming one changes nothing else.
    private enum EntryKey {
        static let kind = "kind", collection = "collection", name = "name"
    }

    /// How many saved collections didn't decode or pass their checks.
    public var unreadableCollectionCount: Int { unreadableCollections.count }

    /// The names the saved collections that didn't decode or pass their checks say they have, in order. One that
    /// says none isn't listed.
    public var unreadableCollectionNames: [String] {
        unreadableCollections.compactMap(\.name)
    }

    /// Take each collection's entry out of the saved entries. A collection that decodes, passes its checks
    /// (``IndicatorCollection/problem``) and fits the set (``IndicatorCollections/set(_:)``) joins ``collections``.
    /// Any other is kept as it was saved: a newer build's, with a kind of entry, a `holds` or a key this build doesn't
    /// know, one past a limit, a second with a name already taken, or a body that isn't an object, which
    /// `JSONSerialization` would stop the process over rather than throw.
    ///
    /// - Parameter entries: The saved entries, in order.
    /// - Returns: The rest of them, in order.
    mutating func takeCollections(from entries: [Any]) -> [Any] {
        var rest: [Any] = []
        rest.reserveCapacity(entries.count)
        for entry in entries {
            guard let object = entry as? [String: Any], object[EntryKey.kind] as? String == Self.collectionKind else {
                rest.append(entry)
                continue
            }
            let body = object[EntryKey.collection]
            let collection = (body as? [String: Any]).flatMap { try? JSONSerialization.data(withJSONObject: $0) }
                .flatMap { try? JSONDecoder().decode(IndicatorCollection.self, from: $0) }
            if let collection, collection.problem == nil, collections[collection.name] == nil,
               (try? collections.set(collection)) != nil {
                continue
            }
            unreadableCollections.append(((body as? [String: Any])?[EntryKey.name] as? String, entry))
        }
        return rest
    }

    /// Each collection as its saved entry, in name order, then those kept as they were saved.
    ///
    /// - Returns: The entries, or `nil` if a collection can't be encoded.
    func collectionEntries() -> [Any]? {
        var entries: [Any] = []
        for collection in collections.all {
            guard let data = try? JSONEncoder().encode(collection),
                  let body = try? JSONSerialization.jsonObject(with: data) else { return nil }
            entries.append([EntryKey.kind: Self.collectionKind, EntryKey.collection: body])
        }
        return entries + unreadableCollections.map(\.entry)
    }

    /// Forget the saved collections kept as they were that say one of these names, as setting or removing a
    /// collection by name does, so the file never names a collection twice.
    ///
    /// - Parameter names: The names.
    mutating func forgetUnreadableCollections(named names: Set<String>) {
        unreadableCollections.removeAll { $0.name.map(names.contains) ?? false }
    }

    /// Does any collection, readable or not, have this name?
    ///
    /// - Parameter name: A collection's name, without `$`.
    /// - Returns: Whether one has it.
    func hasCollection(named name: String) -> Bool {
        collections[name] != nil || unreadableCollectionNames.contains(name)
    }

    /// What uses a collection: each indicator whose predicates name it (``Indicator/Rule/collectionNames``), and
    /// each saved entry this build can't read whose JSON has `$name`, such as a newer build's rule, by the name it
    /// says when it says one.
    ///
    /// - Parameter name: The collection's name, without `$`.
    /// - Returns: Each user, its name in quotes, in the set's order, then the unreadable entries in theirs.
    func uses(of name: String) -> [String] {
        let users = indicators.filter { $0.rule.collectionNames.contains(name) }.map { "“\($0.name)”" }
        let pattern = "\\$" + NSRegularExpression.escapedPattern(for: name) + "(?![A-Za-z0-9_])"
        let unreadable = undecodable.compactMap { entry -> String? in
            guard let data = try? JSONSerialization.data(withJSONObject: entry, options: .fragmentsAllowed),
                  String(decoding: data, as: UTF8.self).range(of: pattern, options: .regularExpression) != nil else {
                return nil
            }
            return ((entry as? [String: Any])?[EntryKey.name] as? String).map { "“\($0)”" }
                ?? "an indicator this Mac Monitor can't read"
        }
        return users + unreadable
    }

    /// Is it the same set as another: identical indicators (``Swift/Array/isIdentical(to:)``) and collections
    /// (``IndicatorCollections/isIdentical(to:)``), and as many collections kept as they were saved? A change that
    /// leaves it so saves nothing. Choices someone made aren't compared.
    ///
    /// - Parameter other: Another set.
    /// - Returns: Whether they're the same.
    func isIdentical(to other: SavedIndicators) -> Bool {
        indicators.isIdentical(to: other.indicators) && collections.isIdentical(to: other.collections)
            && unreadableCollectionCount == other.unreadableCollectionCount
    }

    /// The collections that changed from an earlier set, by name: added, changed, and removed, those kept as they
    /// were saved included. A kept collection replaced by name counts as added.
    ///
    /// - Parameter old: The earlier set.
    /// - Returns: The names, each list in name order.
    func collectionChanges(from old: SavedIndicators) -> (added: [String], changed: [String], removed: [String]) {
        let (added, changed, removed) = collections.changes(from: old.collections)
        let kept = Set(unreadableCollectionNames)
        let forgotten = old.unreadableCollectionNames.filter { !kept.contains($0) && collections[$0] == nil }
        return (added, changed, Array(Set(removed + forgotten)).sorted())
    }
}
