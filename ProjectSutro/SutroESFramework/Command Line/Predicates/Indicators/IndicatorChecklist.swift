//
//  IndicatorChecklist.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/16/26.
//

import Foundation


// MARK: - Indicator checklist
/// What the Filters sheet's Any indicator card lists while it's on: the indicators it filters by, in a group for each
/// ATT&CK tactic, each with whether it's checked. A group counts its checked indicators and says whether all, some or
/// none are, which its checkbox shows.
public struct IndicatorChecklist: Equatable {
    /// How a checkbox is drawn: all of what it stands for are checked, some are, or none.
    public enum CheckState: Equatable {
        case on, mixed, off
    }

    /// One indicator.
    public struct Row: Identifiable, Equatable {
        public let id: UUID
        public let name: String
        /// The ATT&CK technique it finds, such as `T1543.001`.
        public let technique: String?
        public let isChecked: Bool

        /// - Parameter query: What was typed in the Filters sheet's search.
        /// - Returns: Is the query in its name or its technique, ignoring case? Nothing typed finds none.
        public func matches(_ query: String) -> Bool {
            let query = IndicatorChecklist.normalized(query)
            return !query.isEmpty && [name, technique ?? ""].contains { $0.lowercased().contains(query) }
        }
    }

    /// One tactic's indicators, or those with no tactic.
    public struct Group: Identifiable, Equatable {
        /// Its tactic, or `nil` for the indicators with none.
        public let tactic: Indicator.Tactic?
        /// Its indicators, in order.
        public let rows: [Row]

        public var id: String { tactic?.rawValue ?? "none" }
        /// Its name, as ATT&CK writes it.
        public var title: String { tactic?.name ?? "No Tactic" }
        public var checkedCount: Int { rows.filter(\.isChecked).count }
        /// Its checkbox: on when every indicator is checked, off when none is, else mixed.
        public var state: CheckState {
            checkedCount == rows.count ? .on : checkedCount == 0 ? .off : .mixed
        }
        /// Its count, such as "3 of 5".
        public var summary: String { "\(checkedCount) of \(rows.count)" }
        /// Its indicators' identities.
        public var ids: [UUID] { rows.map(\.id) }
        /// Is every indicator checked after its checkbox is clicked? One that's all checked unchecks them all, and
        /// one that's mixed or empty checks them all.
        public var isCheckedByClick: Bool { state != .on }

        /// - Parameter query: What was typed in the Filters sheet's search.
        /// - Returns: Does an indicator of it match?
        public func matches(_ query: String) -> Bool {
            rows.contains { $0.matches(query) }
        }
    }

    /// The groups: a tactic's, in ATT&CK's order, then the indicators with no tactic. None is empty.
    public let groups: [Group]

    /// - Parameters:
    ///   - listed: The indicators the filter filters by, in order (``IndicatorSelection/marking(_:)``).
    ///   - unchecked: The identities of those that are unchecked.
    public init(listed: [Indicator], unchecked: Set<UUID>) {
        let tactics: [Indicator.Tactic?] = Indicator.Tactic.allCases + [nil]
        groups = tactics.compactMap { tactic in
            let rows = listed.filter { $0.tactic == tactic }.map {
                Row(id: $0.id, name: $0.name, technique: $0.technique, isChecked: !unchecked.contains($0.id))
            }
            return rows.isEmpty ? nil : Group(tactic: tactic, rows: rows)
        }
    }

    public var rows: [Row] { groups.flatMap(\.rows) }
    public var checkedCount: Int { rows.filter(\.isChecked).count }
    public var totalCount: Int { rows.count }

    /// - Parameter query: What was typed in the Filters sheet's search.
    /// - Returns: Does an indicator of it match?
    public func matches(_ query: String) -> Bool {
        groups.contains { $0.matches(query) }
    }

    /// - Parameter text: A search.
    /// - Returns: It without the spaces around it, in lowercase.
    static func normalized(_ text: String) -> String {
        text.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }
}


// MARK: - Open and closed groups
/// Which of the checklist's groups are open. Every one is closed to start. A search opens the groups with an indicator
/// it matches, and a click on a group's chevron then reverses that for the group, until the search changes.
public struct IndicatorChecklistExpansion: Equatable {
    /// The groups opened with no search, by identity.
    private var opened: Set<String> = []
    /// The groups reversed while searching, by identity.
    private var reversed: Set<String> = []

    /// Every group closed.
    public init() {}

    /// - Parameters:
    ///   - group: A group.
    ///   - search: What was typed in the Filters sheet's search, or "".
    /// - Returns: Is it open?
    public func isOpen(_ group: IndicatorChecklist.Group, search: String) -> Bool {
        if IndicatorChecklist.normalized(search).isEmpty { return opened.contains(group.id) }
        return group.matches(search) != reversed.contains(group.id)
    }

    /// Open the group if it's closed, or close it.
    ///
    /// - Parameters:
    ///   - group: A group.
    ///   - search: What was typed in the Filters sheet's search, or "".
    public mutating func toggle(_ group: IndicatorChecklist.Group, search: String) {
        if IndicatorChecklist.normalized(search).isEmpty {
            opened.formSymmetricDifference([group.id])
        } else {
            reversed.formSymmetricDifference([group.id])
        }
    }

    /// Forget what a click did to the groups while searching, since the search changed.
    public mutating func searchChanged() {
        reversed = []
    }
}
