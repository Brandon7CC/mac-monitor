//
//  PredicateEvent.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/16/26.
//

import Foundation


// MARK: - The predicate's event
/// A predicate split into the event it is about and the rows that remain, as the indicator editor's Event menu shows
/// them. A predicate is about an event when its first part is that event's payload test, as `event.exec != nil` is,
/// alone or as the first part of a top-level `AND`. Any other predicate is about no event, and its rows are all of it.
///
/// Splitting and joining read and write `NSPredicate` structure, so a predicate that was split joins back to the
/// predicate it was. A text that isn't changed is never written again, so its bytes stay (``PredicateEditorMode``).
public struct PredicateEvent: Equatable {
    /// The event's key under `event`, as `exec`, or `nil` for any event.
    public let event: String?
    /// The rows that remain, or `nil` for none.
    public let rows: NSPredicate?

    /// - Parameters:
    ///   - event: The event's key under `event`, or `nil` for any event.
    ///   - rows: The rows that remain, or `nil` for none.
    public init(event: String?, rows: NSPredicate?) {
        (self.event, self.rows) = (event, rows)
    }

    /// Every event the record has, by its key under `event`, in the order of its readable name.
    public static let all: [String] = PredicateEventTypes.payloads.keys.map { String($0.dropFirst(prefix.count)) }
        .sorted { name(of: $0) < name(of: $1) }

    /// The start of a key path under `event`.
    private static let prefix = "event."

    /// - Parameter event: An event's key under `event`, as `btm_launch_item_add`.
    /// - Returns: Its readable name, as "Btm launch item add".
    public static func name(of event: String) -> String {
        IndicatorFactCatalog.humanized(event)
    }

    // MARK: Splitting and joining
    /// Split a predicate into its event and its rows.
    ///
    /// - Parameter predicate: A parsed predicate, or `nil` for none.
    /// - Returns: Its event and rows. A predicate that names several events, compares `es_event_type`, or names none
    ///   has no event, and all of it is its rows.
    public static func split(_ predicate: NSPredicate?) -> PredicateEvent {
        guard let predicate else { return PredicateEvent(event: nil, rows: nil) }
        let whole = PredicateEvent(event: nil, rows: predicate)
        if let event = event(ofTest: predicate) { return PredicateEvent(event: event, rows: nil) }
        guard let compound = predicate as? NSCompoundPredicate, compound.compoundPredicateType == .and,
              let parts = compound.subpredicates as? [NSPredicate], let first = parts.first,
              let event = event(ofTest: first) else { return whole }
        let rest = Array(parts.dropFirst())
        let rows = rest.count > 1 ? NSCompoundPredicate(andPredicateWithSubpredicates: rest) : rest.first
        if let rows, rows.contains(where: { namesAnotherEvent($0, than: event) }) { return whole }
        return PredicateEvent(event: event, rows: rows)
    }

    /// Join an event and its rows into one predicate.
    ///
    /// - Parameters:
    ///   - event: The event's key under `event`, or `nil` for any event.
    ///   - rows: The rows, or `nil` for none.
    /// - Returns: `event.<name> != nil` and the rows after it in one `AND`, as a text parses to it, the event's test
    ///   alone for no rows, the rows alone for any event, and `nil` for neither.
    public static func joined(_ event: String?, _ rows: NSPredicate?) -> NSPredicate? {
        guard let event else { return rows }
        let test = NSComparisonPredicate(leftExpression: NSExpression(forKeyPath: prefix + event),
                                         rightExpression: NSExpression(forConstantValue: nil), modifier: .direct,
                                         type: .notEqualTo, options: [])
        guard let rows else { return test }
        var parts = [rows]
        if let compound = rows as? NSCompoundPredicate, compound.compoundPredicateType == .and {
            parts = compound.subpredicates.compactMap { $0 as? NSPredicate }
        }
        return NSCompoundPredicate(andPredicateWithSubpredicates: [test] + parts)
    }

    /// - Parameter predicate: A predicate.
    /// - Returns: The event it tests for, when it is `event.<name> != nil`, or `nil` for any other predicate.
    private static func event(ofTest predicate: NSPredicate) -> String? {
        guard let comparison = predicate as? NSComparisonPredicate,
              PredicateEventTypes.payloadTest(comparison)?.isPresent == true else { return nil }
        return String(comparison.leftExpression.keyPath.dropFirst(prefix.count))
    }

    /// - Parameters:
    ///   - expression: One expression a predicate's comparisons read.
    ///   - event: The predicate's event.
    /// - Returns: Is it a key path of another event, or the event's type?
    private static func namesAnotherEvent(_ expression: NSExpression, than event: String) -> Bool {
        guard let key = expression.namedKeyPath else { return false }
        return key == "es_event_type" || key.hasPrefix(prefix) && !owns(event, key)
    }

    /// - Parameters:
    ///   - event: An event's key under `event`.
    ///   - key: A key path.
    /// - Returns: Is it the event's payload, or one of its keys?
    static func owns(_ event: String, _ key: String) -> Bool {
        key == prefix + event || key.hasPrefix(prefix + event + ".")
    }
}


// MARK: - Short keys
public extension PredicateEvent {
    /// - Parameters:
    ///   - key: A key path.
    ///   - event: The event the predicate is about, or `nil`.
    /// - Returns: The key path as a row shows it: without `event.<name>.` for the event's own keys, else whole. A key
    ///   whose short form starts like a key of the record, as an event's `action_type` does, stays whole, so what
    ///   a row shows is always the one key it names.
    static func shortKey(_ key: String, event: String?) -> String {
        guard let event, key.hasPrefix(prefix + event + ".") else { return key }
        let short = String(key.dropFirst(prefix.count + event.count + 1))
        return recordRoots.contains(root(of: short)) ? key : short
    }

    /// - Parameter key: A key path.
    /// - Returns: Its first key.
    private static func root(of key: String) -> String {
        String(key.prefix { $0 != "." })
    }

    /// - Parameters:
    ///   - typed: A key path as it's typed in a row's key chooser, or as ``shortKey(_:event:)`` shows it.
    ///   - event: The event the predicate is about, or `nil`.
    /// - Returns: The key path it writes. A key path that starts at the record, as `process.signing_id`, or at
    ///   `event`, stays as typed, and any other is one of the event's keys.
    static func wholeKey(_ typed: String, event: String?) -> String {
        guard let event, !typed.isEmpty, typed != "event", !typed.hasPrefix(prefix) else { return typed }
        return recordRoots.contains(root(of: typed)) ? typed : prefix + event + "." + typed
    }

    /// The first keys of the key paths that start at the record, other than `event`.
    private static let recordRoots = Set(KeyPathChoices.all.map(root(of:))).subtracting(["event"])
}


// MARK: - Changing the event
public extension PredicateEvent {
    /// What changing the event does to the rows.
    struct Change: Equatable {
        /// The rows after it, or `nil` for none.
        public let rows: NSPredicate?
        /// How many rows it clears: those that name a key the new event doesn't have.
        public let cleared: Int
    }

    /// The rows for a new event. A row that names the old event's keys names the new event's instead when it has
    /// them, with the same kind. A row it can't is cleared, and a group left with no rows goes with them.
    ///
    /// - Parameters:
    ///   - rows: The rows now, or `nil` for none.
    ///   - old: The event now, or `nil` for any event.
    ///   - new: The event to change to, or `nil` for any event.
    /// - Returns: The rows after the change, and how many rows it clears. Nothing changes for an old or new event of
    ///   `nil`, whose rows name their keys whole.
    static func rewriting(_ rows: NSPredicate?, from old: String?, to new: String?) -> Change {
        guard let rows, let old, let new, old != new else { return Change(rows: rows, cleared: 0) }
        let (rewritten, cleared) = rewrite(rows, from: old, to: new)
        return Change(rows: rewritten.flatMap(PredicateBuilder.filled), cleared: cleared)
    }

    /// - Parameters:
    ///   - predicate: A row or a group.
    ///   - old: The event's key now.
    ///   - new: The event's key to change to.
    /// - Returns: The predicate with its rows rewritten, or `nil` when all of it is cleared, and how many rows it
    ///   clears.
    private static func rewrite(_ predicate: NSPredicate, from old: String, to new: String)
        -> (NSPredicate?, cleared: Int) {
        switch predicate {
        case let compound as NSCompoundPredicate:
            let results = compound.subpredicates.compactMap { part in
                (part as? NSPredicate).map { rewrite($0, from: old, to: new) }
            }
            let kept = results.compactMap(\.0)
            let cleared = results.reduce(0) { $0 + $1.cleared }
            return (kept.isEmpty ? nil : NSCompoundPredicate(type: compound.compoundPredicateType,
                                                              subpredicates: kept), cleared)
        case let comparison as NSComparisonPredicate:
            guard let rewritten = rewrite(comparison, from: old, to: new) else { return (nil, 1) }
            return (rewritten, 0)
        default:
            return (predicate, 0)
        }
    }

    /// - Parameters:
    ///   - comparison: A row's comparison.
    ///   - old: The event's key now.
    ///   - new: The event's key to change to.
    /// - Returns: The comparison naming the new event's keys, or `nil` when one of its keys is the old event's and
    ///   the new event hasn't a key of the same kind.
    private static func rewrite(_ comparison: NSComparisonPredicate, from old: String, to new: String)
        -> NSComparisonPredicate? {
        var sides = [comparison.leftExpression, comparison.rightExpression]
        for index in sides.indices {
            guard let key = sides[index].namedKeyPath, owns(old, key) else { continue }
            let moved = prefix + new + key.dropFirst(prefix.count + old.count)
            guard KeyPathChoices.all.contains(moved), sameKind(key, moved) else { return nil }
            sides[index] = NSExpression(forKeyPath: moved)
        }
        return NSComparisonPredicate(leftExpression: sides[0], rightExpression: sides[1],
                                     modifier: comparison.comparisonPredicateModifier,
                                     type: comparison.predicateOperatorType, options: comparison.options)
    }

    /// - Parameters:
    ///   - key: A key path.
    ///   - other: Another.
    /// - Returns: Do they hold the same kind, and compare the same way, with `ANY` or without?
    private static func sameKind(_ key: String, _ other: String) -> Bool {
        PredicateBuilderRow.kind(of: key) == PredicateBuilderRow.kind(of: other)
            && PredicateBuilderRow.comparesWithAny(key) == PredicateBuilderRow.comparesWithAny(other)
    }
}
