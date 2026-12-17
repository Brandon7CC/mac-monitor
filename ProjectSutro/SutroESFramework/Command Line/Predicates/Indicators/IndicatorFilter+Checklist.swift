//
//  IndicatorFilter+Checklist.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/16/26.
//

import Foundation


// MARK: - Checklist
public extension IndicatorFilter {
    /// The indicators the Filters sheet's card lists while the filter is on.
    ///
    /// - Parameter offered: The indicators offered, as ``IndicatorSelection/offered(_:)`` picks them.
    /// - Returns: A group for each tactic, with which indicators are checked.
    func checklist(offered: [Indicator]) -> IndicatorChecklist {
        IndicatorChecklist(listed: IndicatorSelection.marking(offered), unchecked: unchecked)
    }

    /// What the Filters sheet's indicator card's summary says: "Any indicator" when every indicator is checked, how
    /// many are when some aren't, and that it shows nothing when none is.
    ///
    /// - Parameter offered: The indicators offered, as ``IndicatorSelection/offered(_:)`` picks them.
    /// - Returns: The summary, or "Off" when the filter is off or dropped.
    func summary(offered: [Indicator]) -> String {
        guard predicate != nil else { return "Off" }
        let list = checklist(offered: offered)
        if showsNothing(offered: offered) { return "Shows nothing" }
        return list.checkedCount == list.totalCount ? Self.name : "\(list.checkedCount) of \(list.totalCount)"
    }

    /// What the header status and the predicate editor's footer name while the filter filters: "Any indicator" when
    /// every indicator is checked, and how many are when some aren't, as "3 of 40 indicators".
    ///
    /// - Parameter offered: The indicators offered, as ``IndicatorSelection/offered(_:)`` picks them.
    /// - Returns: The name, or `nil` when the filter is off or dropped.
    func filtering(offered: [Indicator]) -> String? {
        guard filtering != nil else { return nil }
        let list = checklist(offered: offered)
        if list.checkedCount == list.totalCount { return Self.name }
        return "\(list.checkedCount) of \(list.totalCount) indicators"
    }
}
