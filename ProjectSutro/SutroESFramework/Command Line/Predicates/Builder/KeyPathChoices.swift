//
//  KeyPathChoices.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - Key path choices
/// What the builder's key list offers: every key path a record has (``RecordKeyPaths``) that the Security Extension
/// compares, and every field an indicator reads of a process's ancestors (``LineageField``), each with what it holds.
/// It leaves out what the Security Extension's compiler refuses for what its value is
/// (``IndicatorField/refusesValue(at:)``): an object, an array of objects, and an object inside one. It keeps each
/// event's payload, as `event.exec`, which names the event's type, and each key of an array's objects that `ANY`
/// compares, as `event.exec.fds.type` (``IndicatorField/comparesWithAny(at:)``). A row writes `ANY` before one, and
/// before a list of strings (``PredicateBuilderRow/comparesWithAny(_:)``).
///
/// They're grouped in sections. When the predicate is about one event, as `event.exec != nil` is, that event's key
/// paths come first, then the process's, the record's own, the ancestors', and every other event's last. While a key
/// is typed, each section lists the key paths that start with it, then the ones that hold it elsewhere, ignoring case.
///
/// Each array of the record that isn't inside an array of objects has its size too, as `event.exec.args.@count`, a
/// number. They're listed with the other numbers, and left out for a list that doesn't take them (``Scope/counts``).
/// With an event picked in the builder's Event menu (``Scope/onlyEvent``), the list holds that event's key paths,
/// then the process's, the record's and the ancestors', and no other event's.
public final class KeyPathChoices {
    /// A key path the list offers.
    struct Choice: Hashable {
        let path: String
        /// What it holds, as the list shows it beside the path: text, a number, yes or no, a list or an object.
        let kind: String
        /// What the schema says it is, or `nil`.
        let summary: String?
        /// How many values the value picker lists for it, which the list shows in place of what it holds.
        var values = 0
    }

    /// Choices under a title.
    struct Section: Hashable {
        let title: String
        let choices: [Choice]
    }

    /// What narrows the list besides what's typed.
    struct Scope: Equatable {
        /// The event the predicate is about, as `exec`, whose key paths come first, or `nil`.
        var event: String?
        /// Does it leave out the other events' key paths? A builder with an event picked does.
        var onlyEvent = false
        /// Does it list the arrays' sizes?
        var counts = true
        /// The kind of key a value can be compared with, or `nil` for every key. It leaves out a key `ANY` compares,
        /// which a comparison of two keys doesn't take.
        var kind: PredicateBuilderRow.Kind?
    }

    /// Every key path it offers, sorted.
    static let all = Set(RecordKeyPaths.shared.paths.filter(isOffered) + counts + LineageField.all.map(\.path))
        .sorted()
    /// The size of each array of the record that isn't inside an array of objects: its key path and `.@count`, which
    /// the Security Extension reads as a number.
    private static let counts = RecordSchema.paths.keys.filter {
        $0.hasSuffix("." + RecordSchema.count) && RecordSchema.lookup($0) == .kind(.number)
            && (try? IndicatorField.record($0)) != nil
    }
    /// - Parameter path: A record's key path.
    /// - Returns: Does the Security Extension compare it, with `ANY` inside an array of objects, or is it an event's
    ///   payload?
    private static func isOffered(_ path: String) -> Bool {
        PredicateEventTypes.payloads[path] != nil || !IndicatorField.refusesValue(at: path)
            || IndicatorField.comparesWithAny(at: path)
    }
    /// The fields read of a process's ancestors, under `lineage` and `launched_by`.
    private static let ancestorPaths = Set(LineageField.all.map(\.path))
    /// Each key path's choice.
    private static let choices: [String: Choice] = {
        var choices = [String: Choice]()
        for (path, node) in RecordKeyPaths.shared.nodes where !path.isEmpty {
            choices[path] = Choice(path: path, kind: kindNames[node.type] ?? node.type, summary: node.summary)
        }
        for field in LineageField.all {
            choices[field.path] = Choice(path: field.path, kind: field.kind == .strings ? "list" : "text",
                                         summary: nil)
        }
        for path in counts {
            let array = path.split(separator: ".").dropLast().last ?? ""
            choices[path] = Choice(path: path, kind: "number", summary: "How many items \(array) has")
        }
        for path in choices.keys {
            choices[path]?.values = Set(ValueChoices.known(for: path).map(\.value)
                + ValueChoices.groups(for: path).flatMap(\.values)).count
        }
        return choices
    }()
    /// What the list calls each JSON type.
    private static let kindNames = ["string": "text", "integer": "number", "number": "number",
                                    "boolean": "yes or no", "array": "list", "object": "object", "null": ""]

    /// The text typed, which narrows the list. Empty lists every key path.
    var typed = "" {
        didSet { sections = Self.sections(typed, scope: scope) }
    }
    /// What narrows the list besides what's typed.
    var scope = Scope() {
        didSet { if scope != oldValue { sections = Self.sections(typed, scope: scope) } }
    }
    /// The event the predicate is about, as `exec`, whose key paths come first, or `nil`.
    var event: String? {
        get { scope.event }
        set { scope.event = newValue }
    }
    /// The sections listed now.
    private(set) var sections = KeyPathChoices.sections("", scope: Scope())
    /// The event whose keys the list shows without their start, or `nil`: the event of a list that holds that event's
    /// keys alone.
    var shortenedEvent: String? { scope.onlyEvent ? scope.event : nil }
    /// The key paths listed now, in order.
    var matches: [String] { sections.flatMap { $0.choices.map(\.path) } }

    /// - Parameters:
    ///   - typed: Text typed in the key chooser.
    ///   - event: The event the predicate is about, or `nil`. With one, a key path's start `event.<name>.` may be left
    ///     out of what's typed.
    /// - Returns: The key paths that start with it, then the ones that hold it elsewhere, ignoring case, or every
    ///   one for nothing typed.
    static func matching(_ typed: String, event: String? = nil) -> [String] {
        guard !typed.isEmpty else { return all }
        let lowered = typed.lowercased(), eventKey = event?.lowercased()
        var starting: [String] = [], holding: [String] = []
        for path in all {
            let lower = path.lowercased()
            if lower.hasPrefix(lowered) || PredicateEvent.shortKey(lower, event: eventKey).hasPrefix(lowered) {
                starting.append(path)
            } else if lower.contains(lowered) {
                holding.append(path)
            }
        }
        return starting + holding
    }

    /// - Parameters:
    ///   - typed: Text typed in the key chooser.
    ///   - event: The event the predicate is about, or `nil`.
    /// - Returns: The key paths ``matching(_:event:)`` lists, in sections, in order, leaving out the empty ones.
    static func sections(_ typed: String, event: String?) -> [Section] {
        sections(typed, scope: Scope(event: event))
    }

    /// - Parameters:
    ///   - typed: Text typed in the key chooser.
    ///   - scope: What narrows the list besides what's typed.
    /// - Returns: The key paths ``matching(_:event:)`` lists, in sections, in order, leaving out the empty ones.
    static func sections(_ typed: String, scope: Scope) -> [Section] {
        var grouped = [String: [Choice]]()
        for path in matching(typed, event: scope.event) where isListed(path, scope) {
            guard let choice = choices[path] else { continue }
            grouped[title(of: path, event: scope.event), default: []].append(choice)
        }
        let order = scope.event.map { [eventTitle($0), "Process", "Record", "Ancestors"]
            + (scope.onlyEvent ? [] : ["Other events"]) } ?? ["Record", "Process", "Ancestors", "Events"]
        return order.compactMap { title in grouped[title].map { Section(title: title, choices: $0) } }
    }

    /// - Parameters:
    ///   - path: A key path.
    ///   - scope: What narrows the list.
    /// - Returns: Is it listed? Not an array's size for a list without them, another event's for a list of one
    ///   event's, or a key that isn't of the kind asked for.
    private static func isListed(_ path: String, _ scope: Scope) -> Bool {
        if !scope.counts, path.hasSuffix("." + RecordSchema.count) { return false }
        if scope.onlyEvent, let event = scope.event, path.hasPrefix("event."), !PredicateEvent.owns(event, path) {
            return false
        }
        guard let kind = scope.kind else { return true }
        return PredicateBuilderRow.kind(of: path) == kind && !PredicateBuilderRow.comparesWithAny(path)
    }

    /// - Parameters:
    ///   - path: A key path.
    ///   - event: The event the predicate is about, or `nil`.
    /// - Returns: The title of the section it's listed under.
    private static func title(of path: String, event: String?) -> String {
        if let event, path == "event." + event || path.hasPrefix("event.\(event).") { return eventTitle(event) }
        if path.hasPrefix("event.") { return event == nil ? "Events" : "Other events" }
        if path.hasPrefix("process.") { return "Process" }
        if ancestorPaths.contains(path) { return "Ancestors" }
        return "Record"
    }

    /// The start of a key path that names where it is, which the list shows in gray: an event's payload, as
    /// `event.exec.`, the process's, as `process.`, or an ancestor's, as `lineage.`. A record's own keys have none.
    ///
    /// - Parameters:
    ///   - path: A key path.
    ///   - event: The event the list shows the keys of without their start (``PredicateEvent/shortKey(_:event:)``),
    ///     or `nil`.
    /// - Returns: The start of the key path as the list shows it, with the dot after it, or an empty string. An
    ///   event's own keys have none, as the section's title says where they are.
    static func prefix(of path: String, event: String? = nil) -> String {
        if PredicateEvent.shortKey(path, event: event) != path { return "" }
        let keys = path.split(separator: ".", omittingEmptySubsequences: false)
        guard keys.count > 1 else { return "" }
        if keys[0] == "event" { return keys.count > 2 ? "event.\(keys[1])." : "event." }
        return keys[0] == "process" || ancestorPaths.contains(path) ? keys[0] + "." : ""
    }

    /// - Parameter event: An event's key under `event`, as `btm_launch_item_add`.
    /// - Returns: Its section's title, as "Btm launch item add event".
    private static func eventTitle(_ event: String) -> String {
        let words = event.replacingOccurrences(of: "_", with: " ")
        return words.prefix(1).uppercased() + words.dropFirst() + " event"
    }
}


// MARK: - The predicate's event
extension KeyPathChoices {
    /// The one event a predicate is about: the event an `es_event_type` comparison names, or the event under
    /// `event` a key path reads, as `event.exec != nil` does.
    ///
    /// - Parameter predicate: The builder's predicate, or `nil`.
    /// - Returns: Its event's key under `event`, as `exec`, or `nil` when it names none, or more than one.
    static func event(in predicate: NSPredicate?) -> String? {
        var named = Set<String>()
        predicate.map { collect(from: $0, into: &named) }
        let known = named.filter { RecordKeyPaths.shared.nodes["event." + $0] != nil }
        return known.count == 1 ? known.first : nil
    }

    /// The one event a predicate's text is about, as ``event(in:)`` finds it, read as the builder reads a text.
    ///
    /// - Parameter text: A predicate's text, such as a sequence step's.
    /// - Returns: Its event's key under `event`, or `nil` when it names none or more than one, or doesn't parse.
    public static func event(inText text: String) -> String? {
        guard !PredicateText.endsInsideQuote(text),
              let predicate = try? PredicateBridge.predicate(withFormat: PredicateText.comparingBooleans(text)) else {
            return nil
        }
        return event(in: predicate)
    }

    /// Add the events a predicate's comparisons name, at any depth.
    ///
    /// - Parameters:
    ///   - predicate: A predicate.
    ///   - named: The events named so far.
    private static func collect(from predicate: NSPredicate, into named: inout Set<String>) {
        if let compound = predicate as? NSCompoundPredicate {
            for part in compound.subpredicates.compactMap({ $0 as? NSPredicate }) { collect(from: part, into: &named) }
            return
        }
        guard let comparison = predicate as? NSComparisonPredicate,
              let key = comparison.leftExpression.namedKeyPath else { return }
        if key == "es_event_type" {
            let right = comparison.rightExpression
            let constants = right.expressionType == .constantValue ? [right.constantValue] : right.constantMembers
            for case let type as String in (constants ?? []).compactMap({ $0 }) {
                for prefix in ["ES_EVENT_TYPE_NOTIFY_", "ES_EVENT_TYPE_AUTH_"] where type.hasPrefix(prefix) {
                    named.insert(type.dropFirst(prefix.count).lowercased())
                }
            }
        } else if key.hasPrefix("event."), let name = key.split(separator: ".").dropFirst().first {
            named.insert(String(name))
        }
    }
}
