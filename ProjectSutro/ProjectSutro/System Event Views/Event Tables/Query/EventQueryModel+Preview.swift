//
//  EventQueryModel+Preview.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 10/26/26.
//

import CoreData
import os
import SutroESFramework


// MARK: - Preview
extension EventQueryModel {
    /// What a predicate matches among every event the tables show from, whatever their filters: how many, and the
    /// first few. It can also say whether one event is among them, and which indicators already mark them.
    struct Preview: Equatable {
        /// A matching event, as its row in the Unified table starts.
        struct Example: Identifiable, Equatable {
            let id: NSManagedObjectID
            let time: String
            let type: String
            /// The initiating process's name.
            let process: String
            let context: String
        }

        var matched = 0
        var total = 0
        /// The events it couldn't be checked on.
        var unchecked = 0
        var examples: [Example] = []
        /// Does it match the event asked about, or `nil` when none was asked about?
        var includesSource: Bool?
        /// The indicators that already mark its first matched events, or `nil` when they weren't counted.
        var overlap: IndicatorOverlap?
    }

    /// Check a predicate on every event, on a context of its own, without changing the tables.
    ///
    /// - Parameters:
    ///   - text: The predicate.
    ///   - audience: What it's for, which decides what it may use.
    ///   - limit: How many matching events to keep as examples.
    ///   - source: An event to say whether it matches, such as the one the predicate was started from.
    ///   - overlap: The indicators to count on the matched events, and the edited indicator's identity, which never
    ///     counts. `nil` counts none.
    /// - Returns: What it matches.
    /// - Throws: The predicate's or the fetch's error, or `CancellationError` once the task is cancelled.
    func preview(_ text: String, for audience: PredicateAudience, examples limit: Int = 5,
                 including source: NSManagedObjectID? = nil,
                 overlap: (set: IndicatorSet, excluding: UUID?)? = nil) async throws -> Preview {
        let context = controller.container.newBackgroundContext()
        let cancelled = OSAllocatedUnfairLock(initialState: false)
        let overlap = overlap.map { OverlapInput(set: $0.set, excluding: $0.excluding) }
        return try await withTaskCancellationHandler {
            try await context.perform {
                /// Parsed on the context's queue, which evaluates it.
                let predicate = try StreamFilter.Predicate(text, for: audience)
                var preview = Preview(total: try context.count(for: ESMessage.request()),
                                      includesSource: source == nil ? nil : false,
                                      overlap: overlap.map { IndicatorOverlap(excluding: $0.excluding) })
                /// One matcher for this queue, as it isn't thread-safe. Only the set's indicators count, not one a
                /// stored verdict names that the set no longer has.
                let marks = overlap.map {
                    (matcher: EventIndicatorMatcher($0.set), listed: Set($0.set.indicators.map(\.id)))
                }
                let byTime = [NSSortDescriptor(key: "mach_time", ascending: true)]
                try Worker(context: context).forEachEvent(matching: predicate.storePredicate, sortedBy: byTime,
                                                          isCurrent: { !cancelled.withLock { $0 } }) { message in
                    let matches: Bool
                    do {
                        matches = try predicate.evaluate(on: message)
                    } catch {
                        preview.unchecked += 1
                        return
                    }
                    guard matches else { return }
                    preview.matched += 1
                    if message.objectID == source { preview.includesSource = true }
                    if let marks, preview.overlap.map({ $0.checked < $0.limit }) == true {
                        preview.overlap?.add(marks.matcher.matches(message).filter { marks.listed.contains($0.id) })
                    }
                    if preview.examples.count < limit {
                        preview.examples.append(Preview.Example(
                            id: message.objectID, time: eventTimeStamp(for: message),
                            type: message.es_event_type ?? "", process: message.process.executable?.name ?? "",
                            context: message.context ?? ""))
                    }
                }
                return preview
            }
        } onCancel: {
            cancelled.withLock { $0 = true }
        }
    }
}


// MARK: - Seen values
extension EventQueryModel {
    /// The values the trace has at a key path, counted on a context of its own (``SeenValues``).
    ///
    /// - Parameter keyPath: A record key path.
    /// - Returns: The values, the most common first, or `nil` when they can't be counted or the fetch failed.
    func seenValues(at keyPath: String) async -> [SeenValues.Value]? {
        let context = controller.container.newBackgroundContext()
        return await context.perform { try? SeenValues.count(keyPath, in: context) }
    }
}


/// The indicators a preview counts, handed to its context's queue, which alone reads them. They're values that never
/// change, so they're safe to send.
private struct OverlapInput: @unchecked Sendable {
    let set: IndicatorSet
    let excluding: UUID?
}
