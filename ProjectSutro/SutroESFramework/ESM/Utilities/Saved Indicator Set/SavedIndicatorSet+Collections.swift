//
//  SavedIndicatorSet+Collections.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - Changing collections
/// The Mac's collections change with the indicators, in one ``SavedIndicatorSet/perform(_:access:caller:)``: one
/// check, one compile and one write. So an import's collections and indicators are taken together or not at all, and
/// an indicator a collection change stops running refuses the change.
extension SavedIndicatorSet {
    /// The set after ``IndicatorRequest/Operation/setCollections``: each collection the request brings added, or put
    /// in place of the one with its name, then its indicators merged in as an add merges them. A
    /// ``IndicatorRequest/Operation/replace`` that brings collections, `macmonitor indicators import --replace` of a
    /// file that carries some, takes them the same way, then makes its indicators the set.
    ///
    /// - Each collection is checked as the Security Extension takes one (``IndicatorCollection/problem``).
    /// - One with the name of a collection the set has that isn't identical, or of one kept as it was saved, is a
    ///   conflict: the request is refused, naming each, unless it says to replace them
    ///   (``IndicatorRequest/replacesCollections``).
    /// - One identical to the set's changes nothing.
    /// - Its indicators are checked against the collections as they'll be, so one can use a collection the request
    ///   brings.
    /// - One that names the collection it was (``IndicatorRequest/collection``) renames it, in this one change: it's
    ///   added under its new name and the one it was is removed (``renaming(_:to:in:)``).
    ///
    /// - Parameters:
    ///   - request: The request.
    ///   - next: The set, which this changes.
    /// - Throws: ``IndicatorRequestProblem`` for no collections, a conflict, a collection that can't be used or a
    ///   rename that can't be made, ``IndicatorCollections/Problem`` for two with one name or more than the Mac may
    ///   have, ``IndicatorCollections/UseProblem/unknown(_:)`` for a rename of a name no collection has, and
    ///   ``IndicatorFileError`` for an indicator that can't join.
    func setting(_ request: IndicatorRequest, in next: inout SavedIndicators) throws {
        guard !request.collections.isEmpty else {
            throw IndicatorRequestProblem("Name the collections to add or replace.")
        }
        let incoming = try IndicatorCollections(request.collections)
        if let problem = incoming.problem { throw IndicatorRequestProblem(problem) }
        let original = try request.collection.map { try renaming($0, to: incoming.all, in: next) }
        let conflicts = incoming.all.filter { collection in
            guard collection.name != original else { return false }
            return next.unreadableCollectionNames.contains(collection.name)
                || (next.collections[collection.name].map { !$0.isIdentical(to: collection) } ?? false)
        }.map(\.name)
        guard conflicts.isEmpty || request.replacesCollections else {
            let named = Self.listed(conflicts.map { "$" + $0 })
            throw IndicatorRequestProblem(conflicts.count == 1
                ? "This Mac already has another collection named \(named). Replace it to use this one."
                : "This Mac already has other collections named \(named). Replace them to use these.")
        }
        if let original {
            next.collections.remove(named: original)
            next.forgetUnreadableCollections(named: [original])
        }
        for collection in incoming.all { try next.collections.set(collection) }
        next.forgetUnreadableCollections(named: Set(incoming.all.map(\.name)))
        let replacing = request.operation == .replace
        guard replacing || !request.indicators.isEmpty else { return }
        try IndicatorFile.validateIncoming(request.indicators, collections: available(for: next))
        next.indicators = replacing ? request.indicators
            : IndicatorExchange.merge(request.indicators, into: next.indicators).indicators
    }

    /// The set after ``IndicatorRequest/Operation/removeCollection``: the collection the request names taken out,
    /// readable or kept as it was saved.
    ///
    /// - Parameters:
    ///   - request: The request.
    ///   - next: The set, which this changes.
    /// - Throws: ``IndicatorRequestProblem`` for no name, or a collection something uses: an indicator, or a saved
    ///   entry this build can't read whose JSON names it, each listed. ``IndicatorCollections/UseProblem/unknown(_:)``
    ///   for a name no collection has.
    func removing(_ request: IndicatorRequest, from next: inout SavedIndicators) throws {
        guard let name = request.collection, !name.isEmpty else {
            throw IndicatorRequestProblem("Name the collection to remove.")
        }
        guard next.hasCollection(named: name) else { throw IndicatorCollections.UseProblem.unknown(name) }
        let users = next.uses(of: name)
        guard users.isEmpty else { throw Self.usedProblem(users, use: name, change: "removed") }
        next.collections.remove(named: name)
        next.forgetUnreadableCollections(named: [name])
    }

    /// Check a rename (``IndicatorRequest/collection`` on ``IndicatorRequest/Operation/setCollections``): one
    /// collection, from a name a collection has, readable or kept as saved, that nothing uses. One renamed to its own
    /// name is an edit, which needs no check of its users.
    ///
    /// - Parameters:
    ///   - original: The name it was, without `$`.
    ///   - incoming: The collections the request brings.
    ///   - next: The set.
    /// - Returns: The name it was, which the change removes.
    /// - Throws: ``IndicatorRequestProblem`` for more than one collection or a collection something uses, each user
    ///   listed, and ``IndicatorCollections/UseProblem/unknown(_:)`` for a name no collection has.
    private func renaming(_ original: String, to incoming: [IndicatorCollection],
                          in next: SavedIndicators) throws -> String {
        guard incoming.count == 1 else { throw IndicatorRequestProblem("Rename one collection at a time.") }
        guard next.hasCollection(named: original) else { throw IndicatorCollections.UseProblem.unknown(original) }
        let users = incoming[0].name == original ? [] : next.uses(of: original)
        guard users.isEmpty else { throw Self.usedProblem(users, use: original, change: "renamed") }
        return original
    }

    /// Why a collection something uses can't be removed or renamed.
    ///
    /// - Parameters:
    ///   - users: What uses it, each named.
    ///   - name: Its name, without `$`.
    ///   - change: What can't be done to it: "removed" or "renamed".
    /// - Returns: The problem, such as "“A” uses $a, so it can't be removed. Change it first."
    static func usedProblem(_ users: [String], use name: String, change: String) -> IndicatorRequestProblem {
        IndicatorRequestProblem("""
            \(listed(users)) \(users.count == 1 ? "uses" : "use") $\(name), so it can't be \(change). Change \
            \(users.count == 1 ? "it" : "them") first.
            """)
    }

    /// - Parameter items: Things to name, in order.
    /// - Returns: Them as a list in a sentence: "a", "a and b", or "a, b and c".
    static func listed(_ items: [String]) -> String {
        guard let last = items.last, items.count > 1 else { return items.first ?? "" }
        return items.dropLast().joined(separator: ", ") + " and " + last
    }
}
