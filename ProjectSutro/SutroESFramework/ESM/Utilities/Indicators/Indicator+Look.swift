//
//  Indicator+Look.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/11/26.
//

import Foundation


// MARK: - A look from another indicator
public extension Indicator {
    /// The indicator a new one started from an event takes its look from: of those the event matched, the one that's
    /// on with the highest severity, then the first by name.
    ///
    /// - Parameter indicators: The indicators the event matched.
    /// - Returns: The indicator, or `nil` when none is on.
    static func lookSource(among indicators: [Indicator]) -> Indicator? {
        bySeverity(indicators.filter(\.isEnabled)).first
    }

    /// Take another indicator's symbol, color, tactic and technique, and nothing else.
    ///
    /// - Parameter source: The indicator to take them from.
    mutating func takeLook(from source: Indicator) {
        symbol = source.symbol
        color = source.color
        tactic = source.tactic
        technique = source.technique
    }

    /// The line the editor's header shows once a look is taken.
    ///
    /// - Parameters:
    ///   - source: The indicator the look came from.
    ///   - events: How many events the indicator was started from.
    /// - Returns: "Symbol, color and ATT&CK come from Download tool, which this event also matches.", or "the last
    ///   event" for a sequence.
    static func lookNote(from source: Indicator, events: Int) -> String {
        "Symbol, color and ATT&CK come from \(source.name), which \(events > 1 ? "the last event" : "this event") "
            + "also matches."
    }
}
