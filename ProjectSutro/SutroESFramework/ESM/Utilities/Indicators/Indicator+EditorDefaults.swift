//
//  Indicator+EditorDefaults.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/11/26.
//

import Foundation


// MARK: - A new indicator
public extension Indicator {
    /// The symbol a new indicator starts with.
    static let newSymbol = "exclamationmark.magnifyingglass"
    /// The color a new indicator starts with.
    static let newColor: Color = .orange

    /// The indicator Add Indicator opens the editor with. It has no name and no condition, so Save stays off until
    /// both are written (``saveBlocker(problem:sensorBlocks:)``).
    ///
    /// - Parameter tactic: The tactic it starts in, such as the one Settings > Indicators shows, or `nil` for none.
    /// - Returns: An unnamed indicator on one event with an empty predicate, Medium, marked with a dot.
    static func new(tactic: Tactic? = nil) -> Indicator {
        Indicator(name: "", description: "", symbol: newSymbol, color: newColor, rule: .event(""), tables: .dot,
                  tactic: tactic, severity: .medium)
    }

    /// Does it still look as a new indicator does: the new symbol and color, with no tactic or technique?
    var hasNewLook: Bool {
        symbol == Self.newSymbol && color == Self.newColor && tactic == nil && technique == nil
    }

    /// Its details in one line, as the editor's folded Details row shows them: "Medium · Command and Control, T1105 ·
    /// Dot". That's its severity, its tactic with its technique, and how the event tables mark it.
    var detailsSummary: String {
        let technique = technique.map { ", \($0)" } ?? ""
        let marks = TableMarks.each.filter { tableMarks.contains($0.mark) }.map(\.title)
        return [severity.name, (tactic?.name ?? "No tactic") + technique,
                marks.isEmpty ? "Not in tables" : marks.joined(separator: ", ")].joined(separator: " · ")
    }

    /// A copy to start a new indicator from. It's someone's own, so it has no pack revision, and it's on.
    ///
    /// - Returns: The indicator with a new identity and " copy" after its name, its rule and look kept.
    func startingCopy() -> Indicator {
        var copy = self
        copy.id = UUID()
        copy.name = "\(name) copy"
        copy.revision = nil
        copy.isEnabled = true
        return copy
    }
}


// MARK: - Swatches
public extension Indicator.Color {
    /// The colors the editor offers as swatches, in ``allCases``' order. Black and primary are left out, as they
    /// nearly vanish on a dark form.
    static let swatches: [Indicator.Color] = allCases.filter { $0 != .black && $0 != .primary }

    /// - Parameter current: The indicator's color now.
    /// - Returns: The swatches, with the current color at the end when it's one they leave out, so an indicator saved
    ///   black or primary keeps its color.
    static func swatches(keeping current: Indicator.Color) -> [Indicator.Color] {
        swatches.contains(current) ? swatches : swatches + [current]
    }
}
