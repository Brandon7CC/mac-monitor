//
//  SeenValues.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/15/26.
//

import CoreData


// MARK: - Values in the trace
/// The values a key path has in the event store, each with how many events have it, for a builder row's value picker.
/// They're counted with one grouped fetch, so only key paths the store keeps as a column or an attribute are read: a
/// column of ``StoreNarrowing/columns``, or a key path of ``StoredEventValues/keyPaths`` whose stored value is the
/// record's. Any other key path, such as an array or a lineage key, has none.
public enum SeenValues {
    /// A value and how many events have it.
    public struct Value: Hashable, Sendable {
        public let value: String
        public let count: Int

        /// - Parameters:
        ///   - value: The value, as a predicate compares it.
        ///   - count: How many events have it.
        public init(_ value: String, count: Int) {
            (self.value, self.count) = (value, count)
        }
    }

    /// Where a key path's values are stored.
    struct Source: Equatable {
        /// The key path on ``ESMessage`` that holds them.
        let storeKeyPath: String
        /// The event type whose events have the key path, or `nil` for every Endpoint Security event.
        let eventType: String?
        /// Does the store keep `nil` where the record writes ""?
        let nilIsEmpty: Bool
        /// Is it a column of the process's that holds a network flow's value too? A flow's process row is slimmer than
        /// its record, and its record has no event type or version, so other values are read from Endpoint Security
        /// events only.
        let holdsFlows: Bool
    }

    /// Values each event has its own of, which would be counted once each.
    private static let perEvent: Set<String> = ["mach_time", "seq_num", "global_seq_num", "time"]

    /// - Parameters:
    ///   - keyPath: A record key path.
    ///   - entity: The store's ``ESMessage`` entity, whose attributes and to-one relationships the key path must walk.
    /// - Returns: Where its values are stored, or `nil` when one grouped fetch can't count them.
    static func source(of keyPath: String, in entity: NSEntityDescription) -> Source? {
        guard !perEvent.contains(keyPath), !keyPath.hasSuffix("audit_token_string") else { return nil }
        let payload = keyPath.split(separator: ".").prefix(2).joined(separator: ".")
        let eventType = PredicateEventTypes.payloads[payload]
        if let column = StoreNarrowing.columns[keyPath] {
            return Source(storeKeyPath: column.name, eventType: eventType, nilIsEmpty: false,
                          holdsFlows: keyPath.hasPrefix("process."))
        }
        // A process's row is shared by its events, which keep their own ages, so an age isn't in the row.
        guard StoredEventValues.keyPaths.subtracting(StoredEventValues.arrays).contains(keyPath),
              !keyPath.hasSuffix("_age_ms"), isAttribute(keyPath, of: entity) else { return nil }
        return Source(storeKeyPath: keyPath, eventType: eventType,
                      nilIsEmpty: StoredEventValues.emptyWhenNil.contains(keyPath), holdsFlows: false)
    }

    /// - Parameters:
    ///   - keyPath: A key path on the entity.
    ///   - entity: The entity.
    /// - Returns: Does it go through to-one relationships to a stored attribute?
    private static func isAttribute(_ keyPath: String, of entity: NSEntityDescription) -> Bool {
        var current = entity
        let keys = keyPath.split(separator: ".").map(String.init)
        for key in keys.dropLast() {
            guard let relationship = current.relationshipsByName[key], !relationship.isToMany,
                  let next = relationship.destinationEntity else { return false }
            current = next
        }
        guard let last = keys.last, let attribute = current.attributesByName[last] else { return false }
        return !attribute.isTransient
    }

    /// Count a key path's values in the event store, the most common first. Run it on the context's queue.
    ///
    /// - Parameters:
    ///   - keyPath: A record key path.
    ///   - context: A context on the event store.
    ///   - limit: The most values returned.
    /// - Returns: The values and their counts, or `nil` when the key path's values can't be counted. Events without
    ///   the value aren't counted, but "" is, where the record writes it.
    /// - Throws: The fetch's error.
    public static func count(_ keyPath: String, in context: NSManagedObjectContext,
                             limit: Int = 500) throws -> [Value]? {
        guard let entity = context.persistentStoreCoordinator?.managedObjectModel.entitiesByName["ESMessage"],
              let source = source(of: keyPath, in: entity) else { return nil }
        let count = NSExpressionDescription()
        count.name = "count"
        count.expression = NSExpression(forFunction: "count:", arguments: [NSExpression(forKeyPath: "es_event_type")])
        count.expressionResultType = .integer64AttributeType
        let events = source.eventType.map { NSPredicate(format: "es_event_type == %@", $0) }
            ?? (source.holdsFlows ? nil : NSPredicate(format: "es_event_type BEGINSWITH %@", "ES_EVENT_TYPE_"))
        let request = ESMessage.request(NSDictionary.self, where: events)
        request.propertiesToFetch = [source.storeKeyPath, count]
        request.propertiesToGroupBy = [source.storeKeyPath]
        var counts: [String: Int] = [:]
        for row in try context.fetch(request) {
            guard let n = (row["count"] as? NSNumber)?.intValue, n > 0 else { continue }
            let value = row[source.storeKeyPath].flatMap(Self.text) ?? (source.nilIsEmpty ? "" : nil)
            if let value { counts[value, default: 0] += n }
        }
        return counts.map { Value($0.key, count: $0.value) }
            .sorted { $0.count != $1.count ? $0.count > $1.count : $0.value < $1.value }
            .prefix(limit).map { $0 }
    }

    /// - Parameter stored: A stored value.
    /// - Returns: It as a predicate writes it in a set, or `nil` for none.
    private static func text(_ stored: Any) -> String? {
        switch stored {
        case let text as String: text
        case let number as NSNumber: number.stringValue
        default: nil
        }
    }
}
