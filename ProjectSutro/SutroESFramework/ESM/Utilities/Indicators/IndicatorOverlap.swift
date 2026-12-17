//
//  IndicatorOverlap.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/11/26.
//

import Foundation


// MARK: - Overlap
/// Which existing indicators already mark the events an edited indicator's preview matched. The editor says so when
/// one marks at least half of them: "Download tool, a shipped indicator, already marks all 37." Only the first
/// ``limit`` matched events are checked, and the edited indicator itself never counts.
public struct IndicatorOverlap: Equatable {
    /// What the editor shows under its preview.
    public struct Hint: Equatable {
        /// The indicator that marks the most of the matched events.
        public let indicator: Indicator
        /// The line that says so.
        public let text: String
    }

    /// How many events one indicator marked, and the indicator.
    private struct Tally: Equatable {
        var count: Int
        let indicator: Indicator
    }

    /// The edited indicator's identity, which never counts, or `nil` for a new one.
    private let excluding: UUID?
    /// The most matched events checked.
    public let limit: Int
    /// How many matched events were checked.
    public private(set) var checked = 0
    /// Each indicator's tally, by identity.
    private var tallies: [UUID: Tally] = [:]

    /// - Parameters:
    ///   - excluding: The edited indicator's identity, or `nil` for a new one.
    ///   - limit: The most matched events to check.
    public init(excluding: UUID?, limit: Int = 1_000) {
        self.excluding = excluding
        self.limit = limit
    }

    /// Count the indicators that mark one matched event. Ignored once ``limit`` events are checked.
    ///
    /// - Parameter marked: The indicators that mark it.
    public mutating func add(_ marked: [Indicator]) {
        guard checked < limit else { return }
        checked += 1
        var seen = Set<UUID>()
        for indicator in marked where indicator.id != excluding && seen.insert(indicator.id).inserted {
            tallies[indicator.id, default: Tally(count: 0, indicator: indicator)].count += 1
        }
    }

    /// The indicator that marks the most of the events checked, when it marks at least half of them. Ties go to the
    /// higher severity, then to the name first in Finder's order.
    ///
    /// - Parameters:
    ///   - matched: How many events the preview matched, which may be more than were checked.
    ///   - isShipped: Does Mac Monitor ship an indicator, by its identity?
    /// - Returns: The hint, or `nil` when no events were checked or none is marked by half of them.
    public func hint(matched: Int, isShipped: (UUID) -> Bool) -> Hint? {
        let best = tallies.values.min { first, second in
            if first.count != second.count { return first.count > second.count }
            if first.indicator.severity != second.indicator.severity {
                return first.indicator.severity > second.indicator.severity
            }
            return first.indicator.name.localizedStandardCompare(second.indicator.name) == .orderedAscending
        }
        guard checked > 0, let best, best.count >= 1, best.count * 2 >= checked else { return nil }
        let amount: String
        if best.count == checked && checked == matched {
            amount = matched == 1 ? "it" : "all \(matched.formatted())"
        } else if best.count == checked {
            amount = "all of the first \(checked.formatted())"
        } else {
            amount = "\(best.count.formatted()) of these \(checked.formatted())"
        }
        let owner = isShipped(best.indicator.id) ? "a shipped indicator" : "one of yours"
        return Hint(indicator: best.indicator, text: "\(best.indicator.name), \(owner), already marks \(amount).")
    }
}
