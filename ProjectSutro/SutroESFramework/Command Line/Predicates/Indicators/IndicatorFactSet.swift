//
//  IndicatorFactSet.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/11/26.
//

import Foundation


// MARK: - An event's facts
/// The facts Start from an Event offers for one recorded event: its type, then the hand list's facts it has, then
/// More Facts, the key paths shipped indicators read. Only the type and the event's subject start ticked
/// (``IndicatorFactCatalog/subject(eventKey:record:)``). A command line is offered but never ticked or split.
/// Arrays and objects aren't offered, but an exec's standard descriptors are, each a `SUBQUERY` of its descriptors
/// (``IndicatorFactCatalog/descriptorFacts(in:)``).
public struct IndicatorFactSet: Hashable, Sendable {
    /// The event's key under `event`, as `exec`.
    public let eventKey: String
    /// The event's type as the app names it, as "EXEC".
    public let typeLabel: String
    /// Its facts, the type first.
    public var facts: [IndicatorFact]
    /// The fact set's title, as "curl ran from zsh".
    public let title: String

    /// - Parameters:
    ///   - record: The event's record, as `JSONSerialization` reads it.
    ///   - collections: The Mac's collections, which a value's "is in" comparisons come from.
    ///   - typeLabel: The event's type as the app names it, or `nil` for its key in words, as "Exec".
    /// - Returns: The facts, or `nil` for a record without one event under `event`.
    public init?(record: [String: Any], collections: IndicatorFactCollections, typeLabel: String? = nil) {
        guard let event = record["event"] as? [String: Any], event.count == 1, let key = event.keys.first else {
            return nil
        }
        eventKey = key
        self.typeLabel = typeLabel ?? IndicatorFactCatalog.humanized(key)
        let subject = IndicatorFactCatalog.subject(eventKey: key, record: record)
        var facts = [IndicatorFact(keyPath: "event.\(key)", label: "Event type", value: .string(self.typeLabel),
                                   comparisons: [.is], isTicked: true, isEventType: true)]
        let more = IndicatorFactCatalog.shippedKeyPaths.filter {
            $0.hasPrefix("event.\(key).") || $0.hasPrefix("process.")
        }
        let paths = IndicatorFactCatalog.listed.map { ($0.keyPath, false) } + more.sorted().map { ($0, true) }
        var seen = Set<String>()
        for (path, isMore) in paths where !IndicatorFactCatalog.excluded(path)
            && !IndicatorFactCatalog.repeats(path, eventKey: key) && seen.insert(path).inserted {
            guard let value = Self.scalar(IndicatorFactCatalog.value(at: path, in: record)) else { continue }
            var fact = IndicatorFact(keyPath: path, label: IndicatorFactCatalog.label(for: path, eventKey: key),
                                     value: value, comparisons: IndicatorFact.comparisons(
                                        for: value, keyPath: path, collections: collections), isMore: isMore)
            if path == "event.exec.command_line" {
                fact.choose(.contains)
            } else if path == subject {
                fact.isTicked = true
                if fact.comparisons.contains(.anyUserLike) { fact.choose(.anyUserLike) }
            }
            facts.append(fact)
        }
        if key == "exec" { facts += IndicatorFactCatalog.descriptorFacts(in: record) }
        self.facts = facts
        title = Self.title(eventKey: key, record: record)
    }

    /// The predicate the ticked facts write, one clause a line joined by `AND`.
    public var predicate: String {
        facts.compactMap(\.clause).joined(separator: "\nAND ")
    }

    /// Does a ticked fact still need a value typed?
    public var needsValue: Bool {
        facts.contains(where: \.needsValue)
    }

    /// - Parameter collections: The Mac's collections.
    /// - Returns: Why its predicate can't be used, as the editor checks it, or `nil` when it can.
    public func problem(with collections: IndicatorCollections) -> String? {
        Self.problem(of: .event(predicate), with: collections)
    }

    /// - Parameters:
    ///   - rule: A rule written from events' facts.
    ///   - collections: The Mac's collections.
    /// - Returns: Why a new indicator with the rule can't be used (``Indicator/problem(with:)``), or `nil` when it can.
    public static func problem(of rule: Indicator.Rule, with collections: IndicatorCollections) -> String? {
        var probe = Indicator.new()
        probe.rule = rule
        return probe.problem(with: collections)
    }

    /// - Parameter object: A record's value.
    /// - Returns: It as a fact's value: a non-empty string, a number as written, or a Boolean. `nil` for anything
    ///   else, `null`, arrays and objects included.
    private static func scalar(_ object: Any?) -> IndicatorFact.Value? {
        switch object {
        case let string as String:
            string.isEmpty ? nil : .string(string)
        case let number as NSNumber where CFGetTypeID(number) == CFBooleanGetTypeID():
            .boolean(number.boolValue)
        case let number as NSNumber:
            .number(number.stringValue)
        default:
            nil
        }
    }

    /// - Parameters:
    ///   - eventKey: The event's key.
    ///   - record: Its record.
    /// - Returns: "curl ran from zsh" for an exec, else the process, the type and the target's name or host, as
    ///   "curl close update".
    private static func title(eventKey: String, record: [String: Any]) -> String {
        let string = { (path: String) in IndicatorFactCatalog.value(at: path, in: record) as? String }
        let process = string("process.executable.name") ?? ""
        if eventKey == "exec" {
            let program = string("event.exec.target.executable.name")
                ?? string("event.exec.target.executable.path").map { ($0 as NSString).lastPathComponent } ?? ""
            return "\(program) ran from \(process)"
        }
        let object = string("event.new_flow.remote_hostname")
            ?? string("target_path").map { ($0 as NSString).lastPathComponent } ?? ""
        let type = eventKey.replacingOccurrences(of: "_", with: " ")
        return [process, type, object].filter { !$0.isEmpty }.joined(separator: " ")
    }
}
