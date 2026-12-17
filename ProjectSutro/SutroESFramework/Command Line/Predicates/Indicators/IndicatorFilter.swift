//
//  IndicatorFilter.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 11/8/26.
//

import Foundation


// MARK: - Indicator filter
/// The event tables' indicator filter as the main window keeps it: Any indicator, which shows only the events of the
/// indicators that are on, mark the tables (``IndicatorSelection/any``) and aren't unchecked, and its predicate as the
/// indicators are now. Every control that shows it reads it from here, so wherever it says the tables show
/// only those events it can be switched off: the Filters sheet's indicator card, whose switch it is, and the
/// predicate editor's footer.
public struct IndicatorFilter: Equatable {
    /// What it's called.
    public static let name = "Any indicator"

    /// Is it on, filtering or dropped? It stays on when it's dropped, so it can be switched off.
    public private(set) var isOn = false
    /// Its predicate, from the indicators as they are now. It's `nil` when it's off, and when it's dropped because no
    /// indicator it filters by is offered.
    public private(set) var predicate: StreamFilter.Predicate?

    /// The indicators unchecked in the Filters sheet, by identity: their events are hidden. Every indicator starts
    /// checked, so one offered later is. An identity that isn't offered right now stays here, so an indicator turned
    /// off in Settings, or missing while the Security Extension reconnects, is still unchecked when it's back. What
    /// the predicate, the checklist and the summary read is limited to the indicators offered. Switching the filter
    /// off forgets them all.
    public private(set) var unchecked: Set<UUID> = []

    /// A filter that's off.
    public init() {}

    /// What the predicate lists when every indicator is unchecked: an identity no indicator has, so no event matches.
    private static let noIndicator = UUID(uuid: (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))

    /// Is it on but filtering nothing, because no indicator it filters by is offered?
    public var isDropped: Bool { isOn && predicate == nil }

    /// Its name while it filters the tables, or `nil` when it's off or dropped.
    public var filtering: String? { predicate == nil ? nil : Self.name }

    /// The filter switched on or off, read from the indicators as they are now. One that stays on keeps the
    /// indicators that are unchecked, whether or not they're offered now. One that's switched off forgets them.
    ///
    /// - Parameters:
    ///   - isOn: Should it show only the indicators' events?
    ///   - offered: The indicators offered, as ``IndicatorSelection/offered(_:)`` picks them.
    ///   - audience: Who the predicate is for.
    /// - Returns: The filter.
    public func switched(_ isOn: Bool, offered: [Indicator], for audience: PredicateAudience) -> IndicatorFilter {
        var next = IndicatorFilter()
        next.isOn = isOn
        guard isOn else { return next }
        next.unchecked = unchecked
        next.predicate = next.checkedPredicate(offered: offered, for: audience)
        return next
    }

    /// The filter with some indicators checked or unchecked. A filter that's off stays off.
    ///
    /// - Parameters:
    ///   - ids: The indicators' identities. One it doesn't filter by is left out.
    ///   - isChecked: Should their events show?
    ///   - offered: The indicators offered, as ``IndicatorSelection/offered(_:)`` picks them.
    ///   - audience: Who the predicate is for.
    /// - Returns: The filter.
    public func checking(_ ids: [UUID], _ isChecked: Bool, offered: [Indicator],
                         for audience: PredicateAudience) -> IndicatorFilter {
        guard isOn else { return self }
        var next = self
        let changed = Set(ids).intersection(IndicatorSelection.marking(offered).map(\.id))
        next.unchecked = isChecked ? unchecked.subtracting(changed) : unchecked.union(changed)
        next.predicate = next.checkedPredicate(offered: offered, for: audience)
        return next
    }

    /// - Parameters:
    ///   - offered: The indicators offered, as ``IndicatorSelection/offered(_:)`` picks them.
    ///   - audience: Who the predicate is for.
    /// - Returns: The predicate for the indicators that aren't unchecked, one that matches no event when all are, or
    ///   `nil` when none is offered.
    private func checkedPredicate(offered: [Indicator], for audience: PredicateAudience) -> StreamFilter.Predicate? {
        let marking = IndicatorSelection.marking(offered)
        guard !marking.isEmpty else { return nil }
        let checked = marking.filter { !unchecked.contains($0.id) }.map(\.id)
        return .listing(checked.isEmpty ? [Self.noIndicator] : checked, for: audience)
    }

    /// Why it can't filter by these indicators: it filters by those offered that mark the tables, as its predicate
    /// does.
    ///
    /// - Parameter offered: The indicators offered, as ``IndicatorSelection/offered(_:)`` picks them.
    /// - Returns: The reason, or `nil` when one it filters by is offered.
    public static func unavailableReason(offered: [Indicator]) -> String? {
        if offered.isEmpty { return "No indicator is on" }
        return offered.contains { !$0.tableMarks.isEmpty } ? nil : "No indicator that's on marks the event tables"
    }

    /// Is it on, with every indicator it filters by unchecked, so no event shows?
    ///
    /// - Parameter offered: The indicators offered, as ``IndicatorSelection/offered(_:)`` picks them.
    /// - Returns: `true` when it filters and none is checked.
    public func showsNothing(offered: [Indicator]) -> Bool {
        predicate != nil && IndicatorSelection.marking(offered).allSatisfy { unchecked.contains($0.id) }
    }

    /// What the Filters sheet's indicator card says it does, or why it's dropped or shows nothing.
    ///
    /// - Parameter offered: The indicators offered, as ``IndicatorSelection/offered(_:)`` picks them.
    /// - Returns: The card's explanation.
    public func about(offered: [Indicator]) -> String {
        if isDropped {
            let reason = Self.unavailableReason(offered: offered) ?? "The indicators' predicates can't be used"
            return "\(reason), so events aren't filtered. Switch it off"
        }
        if showsNothing(offered: offered) {
            return "Every indicator is unchecked, so no event shows. Check one, or switch it off"
        }
        return "Show only the events of the indicators that are on and mark the event tables. Settings > Indicators "
            + "sets what each finds and how it marks them"
    }
}
