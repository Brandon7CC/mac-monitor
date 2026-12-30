//
//  RepresentativeEventPicker.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 10/26/26.
//

import SwiftUI
import CoreData
import SutroESFramework


// MARK: - Representative event
/// A recorded event an indicator can start from, as Start from an Event's list shows it.
struct RepresentativeEvent: Identifiable {
    let id: NSManagedObjectID
    /// The event's own id.
    let uuid: UUID
    let time: String
    let type: String
    /// The initiating process's executable path.
    let process: String
    /// What the event tables' Context column shows for it, as a flow's URL or an exec's command line.
    let context: String

    /// - Parameter message: The event, on its context's queue.
    init(_ message: ESMessage) {
        id = message.objectID
        uuid = message.id
        time = eventTimeStamp(for: message)
        type = message.es_event_type ?? ""
        process = message.initiating_path ?? ""
        context = message.context ?? ""
    }

    /// - Parameter limit: How many events.
    /// - Returns: The newest events, newest first. None when the store can't be read.
    static func recent(limit: Int = 500) async -> [RepresentativeEvent] {
        await recent(including: [], limit: limit)
    }

    /// - Parameters:
    ///   - ids: Events to list first, by their ids, such as those a window opened with. One no longer stored is left
    ///     out.
    ///   - limit: How many of the newest events.
    /// - Returns: Those events, then the newest, newest first, each once.
    static func recent(including ids: [UUID], limit: Int = 500) async -> [RepresentativeEvent] {
        let context = CoreDataController.shared.container.newBackgroundContext()
        return await context.perform {
            let newest = NSSortDescriptor(key: "mach_time", ascending: false)
            let wanted = ESMessage.request(where: NSPredicate(format: "id IN %@", ids), sortedBy: [newest],
                                           loaded: true)
            let request = ESMessage.request(sortedBy: [newest], loaded: true)
            request.fetchLimit = limit
            let included = ids.isEmpty ? [] : (try? context.fetch(wanted)) ?? []
            let fetched = included + ((try? context.fetch(request)) ?? [])
            var seen = Set<NSManagedObjectID>()
            return fetched.filter { seen.insert($0.objectID).inserted }.map(RepresentativeEvent.init)
        }
    }

    /// - Returns: Are any events recorded?
    @MainActor
    static var anyRecorded: Bool {
        ((try? CoreDataController.shared.container.viewContext.count(for: ESMessage.request())) ?? 0) > 0
    }

    /// - Parameter id: An event's object id.
    /// - Returns: The event's own id, or `nil` when it's gone.
    @MainActor
    static func uuid(of id: NSManagedObjectID) -> UUID? {
        let message = try? CoreDataController.shared.container.viewContext.existingObject(with: id) as? ESMessage
        return message?.isDeleted == false ? message?.id : nil
    }

    /// - Parameter uuid: An event's own id.
    /// - Returns: The event on the view context, or `nil` when it's no longer stored.
    @MainActor
    static func stored(_ uuid: UUID) -> ESMessage? {
        let request = ESMessage.request(where: NSPredicate(format: "id == %@", uuid as CVarArg))
        request.fetchLimit = 1
        return (try? CoreDataController.shared.container.viewContext.fetch(request))?.first
    }
}


// MARK: - Picked event
/// An event picked in Start from an Event, read once: its record, its facts and the indicators it matched.
struct PickedEvent: Identifiable {
    let id: NSManagedObjectID
    let uuid: UUID
    let time: Date
    /// Its record, as Export telemetry writes it.
    let record: [String: Any]
    /// Its facts, as they're ticked and typed.
    var facts: IndicatorFactSet
    /// The indicators it matched, which a new indicator may take its look from.
    let marked: [Indicator]

    /// Read an event the picker lists.
    ///
    /// - Parameters:
    ///   - id: The event's object id.
    ///   - collections: The Mac's collections, as the picker checks a value against them.
    /// - Returns: The event, or `nil` when it's gone or its record has no event. Its type is named as the event
    ///   tables name it, as "XPC_CONNECT".
    @MainActor
    static func picked(_ id: NSManagedObjectID, collections: IndicatorFactCollections) -> PickedEvent? {
        let context = CoreDataController.shared.container.viewContext
        guard let message = try? context.existingObject(with: id) as? ESMessage, !message.isDeleted,
              let data = IndicatorStore.shared.json(of: message).data(using: .utf8),
              let record = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let facts = IndicatorFactSet(record: record, collections: collections,
                                           typeLabel: message.es_event_type.map(EventNames.chartLabel))
        else { return nil }
        return PickedEvent(id: id, uuid: message.id, time: message.message_darwin_time ?? .distantPast,
                           record: record, facts: facts, marked: IndicatorStore.shared.marks(for: message).indicators)
    }

    /// The indicator a new indicator started from it takes its look from, or `nil` for none.
    var look: Indicator? {
        Indicator.lookSource(among: marked)
    }
}
