//
//  ValuePickerModel.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/15/26.
//

import Foundation


// MARK: - Picker model
/// What a builder row's value picker shows and does, apart from its views. It holds the set's values in order, and
/// lists them in sections: the values in the set, the values the schema lists for the key, the groups of values that
/// go together, and the values the trace has. Each value shows once, in the first section that has it. A value
/// picked goes at the end of the set, and one taken out leaves the others in place, so picking it again undoes it.
/// Lines stay where they are as values are picked: In this set lists the set as the picker opened, and what's typed
/// or pasted since.
struct ValuePickerModel {
    /// One line of the picker.
    enum Line: Hashable {
        /// A section's title, and how many lines it has, or `nil` to say no count.
        case section(String, count: Int?)
        /// A group of values, its lines under it.
        case group(ValueChoices.Group)
        case value(String)
    }

    /// Is a group's every value in the set, some or none?
    enum GroupState {
        case all, some, none
    }

    /// The row's key path.
    let keyPath: String
    /// The set's values, in order.
    private(set) var members: [String]
    /// What In this set lists: the set's values as the picker opened, then each one typed or pasted.
    private var listed: [String]
    /// The values the schema lists for the key.
    let known: [ValueChoices.Known]
    /// The groups of values the key takes.
    let groups: [ValueChoices.Group]
    /// The trace's values, the most common first, or `nil` while they aren't known or the trace has none to offer.
    var seen: [SeenValues.Value]?
    /// What the search field holds. The lines show only values that contain it, ignoring case.
    var filter = ""
    /// Does the key hold numbers, so that only a number can be added?
    let takesNumbersOnly: Bool

    /// - Parameters:
    ///   - keyPath: The row's key path.
    ///   - members: The set's values.
    ///   - takesNumbersOnly: Does the key hold numbers?
    init(keyPath: String, members: [String], takesNumbersOnly: Bool = false) {
        self.keyPath = keyPath
        self.members = members
        listed = members
        self.takesNumbersOnly = takesNumbersOnly
        known = ValueChoices.known(for: keyPath)
        groups = ValueChoices.groups(for: keyPath)
    }

    // MARK: Lines
    /// The sections, each with its title, then the lines under it. A group's values are its children
    /// (``children(of:)``), not here. An empty section isn't shown.
    var lines: [Line] {
        var shown = Set<String>()
        var lines: [Line] = []
        func add(_ title: String, _ values: [String], counted: Bool = false) {
            let fresh = values.filter { matches($0) && shown.insert($0).inserted }
            guard !fresh.isEmpty else { return }
            lines.append(.section(title, count: counted ? members.count : nil))
            lines += fresh.map(Line.value)
        }
        add("In this set", listed, counted: true)
        add("Known values", known.map(\.value))
        let groupLines = groups.filter { !children(of: $0).isEmpty }
        if !groupLines.isEmpty {
            lines.append(.section("Groups", count: nil))
            lines += groupLines.map(Line.group)
        }
        add("Seen in this trace", (seen ?? []).map(\.value))
        return lines
    }

    /// What the picker says when it lists no line, or `nil` when it lists some.
    var emptyNote: String? {
        guard lines.isEmpty else { return nil }
        return filter.trimmingCharacters(in: .whitespaces).isEmpty
            ? "No suggestions for this key. Type a \(takesNumbersOnly ? "number" : "value") and press Return."
            : "Nothing matches. Press Return to add it."
    }

    /// - Parameter group: A group.
    /// - Returns: Its values that the search finds.
    func children(of group: ValueChoices.Group) -> [String] {
        group.values.filter(matches)
    }

    /// - Parameter value: A value.
    /// - Returns: Does the search find it? Every value, with nothing typed.
    private func matches(_ value: String) -> Bool {
        let search = filter.trimmingCharacters(in: .whitespaces)
        return search.isEmpty || value.range(of: search, options: [.caseInsensitive, .diacriticInsensitive]) != nil
    }

    /// - Parameter value: A value.
    /// - Returns: What it means, from the schema's values, or `nil`.
    func description(of value: String) -> String? {
        known.first { $0.value == value }?.description
    }

    /// - Parameter value: A value.
    /// - Returns: How many of the trace's events have it, or `nil` when it isn't among them.
    func count(of value: String) -> Int? {
        seen?.first { $0.value == value }?.count
    }

    /// The most events any one value has, which the bars are measured against.
    var mostSeen: Int {
        seen?.map(\.count).max() ?? 0
    }

    // MARK: Picking
    /// - Parameter value: A value.
    /// - Returns: Is it in the set?
    func contains(_ value: String) -> Bool {
        members.contains(value)
    }

    /// - Parameter group: A group.
    /// - Returns: Whether the set has all, some or none of its values.
    func state(of group: ValueChoices.Group) -> GroupState {
        let held = group.values.filter(members.contains).count
        return held == 0 ? .none : held == group.values.count ? .all : .some
    }

    /// Put a value in the set, at its end, or take it out.
    ///
    /// - Parameter value: The value.
    mutating func toggle(_ value: String) {
        if let index = members.firstIndex(of: value) {
            members.remove(at: index)
        } else {
            members.append(value)
        }
    }

    /// Put every value of a group in the set, or take them all out when it has them all.
    ///
    /// - Parameter group: The group.
    mutating func toggle(_ group: ValueChoices.Group) {
        if state(of: group) == .all {
            members.removeAll(where: group.values.contains)
        } else {
            members += group.values.filter { !members.contains($0) }
        }
    }

    /// Add values typed or pasted, one a line, at the end of the set. Blank lines, values the set has and, for a key
    /// that holds numbers, values that aren't numbers are left out.
    ///
    /// - Parameter text: A value, or a list of them, one a line.
    /// - Returns: How many were added, and the lines left out because they aren't numbers.
    @discardableResult
    mutating func add(_ text: String) -> (added: Int, refused: [String]) {
        var added = 0, refused: [String] = []
        for line in text.split(whereSeparator: \.isNewline) {
            let value = line.trimmingCharacters(in: .whitespaces)
            guard !value.isEmpty, !members.contains(value) else { continue }
            if takesNumbersOnly, PredicateBuilderRow.number(value) == nil {
                refused.append(value)
                continue
            }
            members.append(value)
            /// One the set had when the picker opened is picked again where it's listed.
            if !listed.contains(value) { listed.append(value) }
            added += 1
        }
        return (added, refused)
    }
}
