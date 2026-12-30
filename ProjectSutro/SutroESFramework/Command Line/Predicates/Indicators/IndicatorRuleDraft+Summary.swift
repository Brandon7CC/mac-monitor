//
//  IndicatorRuleDraft+Summary.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/10/26.
//

import Foundation


// MARK: - Summary
public extension IndicatorRuleDraft {
    /// The picked kind's rule in one plain sentence, as the editor says it under the Rule card. It names the steps,
    /// the window as its field shows it, and what the events share by its named choice (``SameScope``), never a key
    /// path unless the choice is Custom: "Tags the event that completes step_1 then step_2 within 1 minute, all in
    /// one process."
    var plainSummary: String {
        switch kind {
        case .event: "Tags each event that matches."
        case .sequence: sequenceSummary
        case .threshold: thresholdSummary
        }
    }

    /// - Parameter id: A step's id.
    /// - Returns: What the editor calls it: its name, or Step and its place while it has none.
    func title(of id: UUID) -> String {
        let name = self[step: id].name.trimmingCharacters(in: .whitespaces)
        guard name.isEmpty else { return name }
        return "Step \((steps.firstIndex { $0.id == id } ?? steps.count) + 1)"
    }

    /// A sequence in a sentence: its steps in order joined by "then", or how many of them in any order.
    private var sequenceSummary: String {
        let names = steps.map { title(of: $0.id) }
        let scope = self[scope: .sequence].phrase(in: .sequence, keys: sequence.by)
        let within = sequenceWithin.text
        guard sequence.order == .unordered else {
            return "Tags the event that completes \(names.joined(separator: " then ")) within \(within), \(scope)."
        }
        let count = sequence.atLeast >= steps.count ? "all" : "any \(sequence.atLeast)"
        return "Tags \(count) of \(names.joined(separator: ", ")), in any order, within \(within), \(scope)."
    }

    /// A threshold in a sentence: the match that reaches the count, and how long it stays quiet after.
    private var thresholdSummary: String {
        let scope = self[scope: .threshold].phrase(in: .threshold, keys: threshold.by)
        let quiet = suppresses ? ", then stays quiet for \(thresholdSuppress.text)" : ""
        return "Tags the \(Self.ordinal(threshold.matches)) matching event within \(thresholdWithin.text) \(scope)"
            + "\(quiet)."
    }

    /// - Parameter number: A count.
    /// - Returns: It as an English ordinal: "1st", "2nd", "3rd", "11th" or "22nd".
    internal static func ordinal(_ number: Int) -> String {
        let suffixes = [1: "st", 2: "nd", 3: "rd"]
        let suffix = (11...13).contains(abs(number) % 100) ? "th" : suffixes[abs(number) % 10] ?? "th"
        return "\(number)\(suffix)"
    }
}
