//
//  IndicatorFactSequence.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/11/26.
//

import Foundation


// MARK: - Events as a sequence
/// Two to eight recorded events as Start from an Event offers them for a sequence: a step for each, in time order,
/// with its facts, a window that holds the gap between the first and the last, and what ties the steps. Same process
/// and Same session are offered when every event shares them. A value a later event shares with an earlier one, such
/// as the file one wrote and the next ran, is offered as a link. It only writes an ``IndicatorSequence``.
public struct IndicatorFactSequence: Hashable, Sendable {
    /// One event's step.
    public struct Step: Hashable, Sendable {
        /// Its name in the sequence: the event's key, then `_2` and on for repeats.
        public let name: String
        /// Its event's facts.
        public var facts: IndicatorFactSet
        /// When its event happened.
        public let time: Date
        /// Its event's place in the events the sequence was made from, which a picker writes its facts back to.
        public let event: Int
    }

    /// A value a later step's event shares with an earlier one's, offered as a join.
    public struct LinkOffer: Identifiable, Hashable, Sendable {
        /// The later step's index.
        public let step: Int
        /// The earlier step's index.
        public let earlier: Int
        /// The key path on the later step's event.
        public let field: String
        /// The key path on the earlier step's event.
        public let stepField: String
        /// What the picker calls it, as "Runs that file".
        public let label: String
        /// The value both have.
        public let value: String
        /// Does it write a join?
        public var isTicked: Bool

        public var id: String { "\(step) \(earlier) \(field) \(stepField)" }
    }

    /// The pairs a link is offered for: a key path on the later event, one on the earlier, and the label. An exec's
    /// `target_path` is never read, as it's the program the exec's own pairs read
    /// (``IndicatorFactCatalog/repeats(_:eventKey:)``).
    static let linkFields = [
        ("target_path", "target_path", "Same path"),
        ("event.exec.target.executable.path", "target_path", "Runs that file"),
        ("event.exec.target.executable.path", "event.exec.target.executable.path", "Runs the same program"),
        ("process.executable.path", "target_path", "Run by that file"),
        ("process.executable.path", "event.exec.target.executable.path", "Run by the program it ran"),
        ("process.executable.path", "process.executable.path", "Same program")
    ]

    /// The windows Within is first offered, in seconds, before whole hours.
    static let ladder = [5, 10, 30, 60, 300, 600, 1_800, 3_600]

    /// The steps, in time order.
    public var steps: [Step]
    /// The seconds from the first event to the last.
    public let gap: TimeInterval
    /// The sequence's window in seconds: Within.
    public var within: Int
    /// What every step's event shares: one process, one session, or nothing.
    public var scope: IndicatorRuleDraft.SameScope
    /// Do the events share one process, by pid and pidversion? `nil` when one has no audit token.
    public let sameProcess: Bool?
    /// Do the events share one session? `nil` when one has no session.
    public let sameSession: Bool?
    /// Each event's pid and session, in order, for the note that says they differ.
    let pids: [String], sessions: [String]
    /// The links offered.
    public var links: [LinkOffer]

    /// - Parameter events: Each event's facts, record and time, in any order.
    /// - Returns: The sequence, or `nil` for fewer than 2 or more than 8 events.
    public init?(events: [(facts: IndicatorFactSet, record: [String: Any], time: Date)]) {
        guard IndicatorSequence.Limits.steps.contains(events.count) else { return nil }
        let sorted = events.enumerated().sorted { $0.element.time < $1.element.time }
        var counts: [String: Int] = [:]
        steps = sorted.map { index, event in
            let key = event.facts.eventKey
            counts[key, default: 0] += 1
            let count = counts[key] ?? 1
            return Step(name: count == 1 ? key : "\(key)_\(count)", facts: event.facts, time: event.time,
                        event: index)
        }
        let (first, last) = (sorted.first?.element.time ?? .distantPast, sorted.last?.element.time ?? .distantPast)
        gap = last.timeIntervalSince(first)
        within = Self.within(for: gap)
        let read = { (path: String) in sorted.map { IndicatorFactCatalog.value(at: path, in: $0.element.record) } }
        let (pidValues, versions) = (read("process.audit_token.pid"), read("process.audit_token.pidversion"))
        let tokens = zip(pidValues, versions).map { pid, version in
            pid.flatMap { pid in version.map { "\(pid) \($0)" } }
        }
        pids = pidValues.map { $0.map { "\($0)" } ?? "?" }
        sessions = read(IndicatorRuleDraft.SameScope.sessionKey).map { $0.map { "\($0)" } ?? "?" }
        sameProcess = Self.allSame(tokens)
        sameSession = Self.allSame(read(IndicatorRuleDraft.SameScope.sessionKey).map { $0.map { "\($0)" } })
        scope = sameProcess == true ? .process : sameSession == true ? .session : .any
        links = Self.offers(sorted.map { ($0.element.facts.eventKey, $0.element.record) })
    }

    /// - Parameter values: Each event's value, or `nil` where one has none.
    /// - Returns: Are they all the same? `nil` when one is missing.
    private static func allSame(_ values: [String?]) -> Bool? {
        let present = values.compactMap { $0 }
        guard present.count == values.count else { return nil }
        return Set(present).count == 1
    }

    /// - Parameter events: The events' keys and records, in time order.
    /// - Returns: The links offered: each pair of equal non-empty values, ticked, at most a step's joins for each
    ///   later step.
    private static func offers(_ events: [(key: String, record: [String: Any])]) -> [LinkOffer] {
        let string = { (path: String, index: Int) -> String? in
            guard !IndicatorFactCatalog.repeats(path, eventKey: events[index].key) else { return nil }
            return (IndicatorFactCatalog.value(at: path, in: events[index].record) as? String).flatMap {
                $0.isEmpty ? nil : $0
            }
        }
        return events.indices.dropFirst().flatMap { step in
            events.indices.prefix(step).flatMap { earlier in
                linkFields.compactMap { field, stepField, label -> LinkOffer? in
                    guard let value = string(field, step), string(stepField, earlier) == value else { return nil }
                    return LinkOffer(step: step, earlier: earlier, field: field, stepField: stepField, label: label,
                                     value: value, isTicked: true)
                }
            }
            .prefix(IndicatorSequence.Limits.joins)
        }
    }

    /// - Parameter gap: Seconds between the first event and the last.
    /// - Returns: The first rung of the ladder, then whole hours, that holds the gap, within a sequence's limits.
    static func within(for gap: TimeInterval) -> Int {
        let limits = IndicatorSequence.Limits.within
        let hours = Int((gap / 3_600).rounded(.up)) * 3_600
        let rung = ladder.first { Double($0) >= gap } ?? hours
        return min(max(rung, limits.lowerBound), limits.upperBound)
    }

    /// Why it can't be chosen yet: a later step nothing ties to the steps before it, while no scope is shared, or
    /// what the editor finds wrong with the sequence it writes (``IndicatorFactSet/problem(of:with:)``).
    ///
    /// - Parameter collections: The Mac's collections.
    /// - Returns: The reason, or `nil` when it can be chosen.
    public func problem(with collections: IndicatorCollections) -> String? {
        let untied = steps.indices.dropFirst().contains { step in !links.contains { $0.isTicked && $0.step == step } }
        if scope == .any, untied { return "Tie the steps: tick a shared value, Same process or Same session." }
        return IndicatorFactSet.problem(of: .sequence(sequence), with: collections)
    }

    /// The gap in words: "They were 1.1 s apart.", in tenths under 10 seconds, whole seconds under a minute, else
    /// minutes.
    public var gapText: String {
        let text = if gap < 10 {
            String(format: "%.1f s", gap)
        } else if gap < 60 {
            "\(Int(gap.rounded())) s"
        } else {
            "\(Int((gap / 60).rounded())) min"
        }
        return "They were \(text) apart."
    }

    /// Why Same process can't be ticked, as "Not here: pid 4122 then 4131.", or `nil` when it can.
    public var processNote: String? {
        sameProcess == true ? nil : "Not here: pid \(Self.listed(pids))."
    }

    /// Why Same session can't be ticked, as "Not here: session 100012 then 100013.", or `nil` when it can.
    public var sessionNote: String? {
        sameSession == true ? nil : "Not here: session \(Self.listed(sessions))."
    }

    /// - Parameter values: Values in order.
    /// - Returns: Them as "1, 2 then 3".
    private static func listed(_ values: [String]) -> String {
        guard let last = values.last, values.count > 1 else { return values.joined() }
        return values.dropLast().joined(separator: ", ") + " then " + last
    }

    /// The sequence it writes: ordered, within its window, by its scope's key paths, each step's predicate from its
    /// ticked facts, and a join for each ticked link.
    public var sequence: IndicatorSequence {
        IndicatorSequence(order: .ordered, within: within, by: scope.keys ?? [], steps: steps.indices.map { index in
            IndicatorSequence.Step(name: steps[index].name, predicate: steps[index].facts.predicate,
                                   join: links.filter { $0.isTicked && $0.step == index }.map { link in
                IndicatorSequence.Join(field: link.field, step: steps[link.earlier].name, stepField: link.stepField)
            })
        })
    }
}
