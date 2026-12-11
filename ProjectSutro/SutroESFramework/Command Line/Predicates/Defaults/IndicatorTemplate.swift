//
//  IndicatorTemplate.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/11/26.
//

import Foundation


// MARK: - Template
/// A starting point for a new indicator, as the New Indicator sheet offers it: a blank rule of each kind, or a common
/// shape filled in, with the parts to change written as blanks such as `"<folder>"` (``Indicator/templateBlanks``).
/// No template has a tactic, as the tactic is never guessed.
public struct IndicatorTemplate: Identifiable, Hashable {
    /// What it's known by, such as `program_in_folder`.
    public let id: String
    /// What its card is called.
    public let title: String
    /// The line under its title.
    public let detail: String
    /// Its card's symbol, and for a shape, the indicator's.
    public let symbol: String
    /// Its card's tint, and for a shape, the indicator's color.
    public let color: Indicator.Color
    /// The rule the indicator starts with.
    public let rule: Indicator.Rule

    /// The kind of its rule.
    public var kind: Indicator.Rule.Kind { rule.kind }

    /// Is it one of the blanks, whose indicator keeps a new indicator's look?
    public var isBlank: Bool { Self.blanks.contains(self) }

    /// - Parameter tactic: The tactic a blank starts in, such as the one Settings > Indicators shows.
    /// - Returns: A new indicator with the template's rule. A blank keeps a new indicator's symbol and color, and a
    ///   shape takes its own.
    public func indicator(tactic: Indicator.Tactic? = nil) -> Indicator {
        var indicator = Indicator.new(tactic: tactic)
        indicator.rule = rule
        if !isBlank { (indicator.symbol, indicator.color) = (symbol, color) }
        return indicator
    }

    /// - Parameter kind: A kind of rule.
    /// - Returns: The symbol the blank of that kind shows, which names the kind on a shape's card.
    public static func symbol(for kind: Indicator.Rule.Kind) -> String {
        blanks.first { $0.kind == kind }?.symbol ?? Indicator.newSymbol
    }
}


// MARK: - Blanks
public extension IndicatorTemplate {
    /// One blank of each kind, in the Kind control's order. A sequence and a threshold start as the editor seeds them
    /// (``IndicatorRuleDraft/Seed``): a minute's window, tied to one process.
    static let blanks: [IndicatorTemplate] = [
        IndicatorTemplate(id: "blank_event", title: "One Event", detail: "Tag each event that matches.",
                          symbol: "smallcircle.filled.circle", color: Indicator.newColor, rule: .event("")),
        IndicatorTemplate(id: "blank_sequence", title: "Sequence", detail: "Tag steps that happen in order.",
                          symbol: "list.number", color: Indicator.newColor,
                          rule: .sequence(IndicatorSequence(order: .ordered, within: Seed.within, by: Seed.by,
                                                            steps: Seed.stepNames.map {
                                                                IndicatorSequence.Step(name: $0, predicate: "")
                                                            }))),
        IndicatorTemplate(id: "blank_threshold", title: "Threshold",
                          detail: "Tag a match that happens many times in a window.", symbol: "chart.bar",
                          color: Indicator.newColor,
                          rule: .threshold(IndicatorThreshold(predicate: "", matches: Seed.matches, within: Seed.within,
                                                              by: Seed.by))),
    ]

    /// What the editor seeds a sequence and a threshold with.
    private typealias Seed = IndicatorRuleDraft.Seed
}


// MARK: - Common shapes
public extension IndicatorTemplate {
    /// Common rules, filled in, each with at least one blank to fill.
    static let shapes: [IndicatorTemplate] = [
        IndicatorTemplate(id: "program_in_folder", title: "A program runs from a folder",
                          detail: "Pick the folder, such as /Users/Shared.", symbol: "folder", color: .blue,
                          rule: .event(lines("event.exec != nil",
                                             #"event.exec.target.executable.path BEGINSWITH "<folder>""#))),
        IndicatorTemplate(id: "file_in_folder", title: "A file is written to a folder",
                          detail: "Pick the folder. Any file type.", symbol: "doc", color: .teal,
                          rule: .event(written)),
        IndicatorTemplate(id: "program_run_by", title: "A program is run by another",
                          detail: "Pick both programs by name.", symbol: "arrow.triangle.branch", color: .purple,
                          rule: .event(lines("event.exec != nil",
                                             #"process.executable.name == "<parent program name>""#,
                                             #"event.exec.target.executable.name == "<program name>""#))),
        IndicatorTemplate(id: "connects_to_host", title: "A program connects to a host",
                          detail: "Pick the host, or the end of its name.", symbol: "network", color: .indigo,
                          rule: .event(lines("event.new_flow != nil",
                                             #"event.new_flow.remote_hostname ENDSWITH "<host>""#))),
        IndicatorTemplate(id: "many_times", title: "Something happens many times",
                          detail: "10 files opened in a folder within a minute, per process.", symbol: "chart.bar",
                          color: .orange,
                          rule: .threshold(IndicatorThreshold(
                              predicate: lines("event.open != nil", #"target_path BEGINSWITH "<folder>""#),
                              matches: Seed.matches, within: Seed.within, by: Seed.by))),
        IndicatorTemplate(id: "written_then_run", title: "A file is written, then run",
                          detail: "Two steps within a minute: a write to a folder, then running that file.",
                          symbol: "arrow.down.doc", color: .red,
                          rule: .sequence(IndicatorSequence(order: .ordered, within: Seed.within, steps: [
                              IndicatorSequence.Step(name: "written", predicate: written),
                              IndicatorSequence.Step(name: "run", predicate: "event.exec != nil", join: [
                                  IndicatorSequence.Join(field: "event.exec.target.executable.path", step: "written",
                                                         stepField: "target_path"),
                              ]),
                          ]))),
    ]

    /// The names of the blanks the shapes leave to fill, such as `folder`. Only these stop Save
    /// (``Indicator/templateBlanks``).
    static let blankNames = Set(shapes.flatMap { Indicator.bracketedNames(in: $0.rule) })

    /// A modified file closed in a folder.
    private static var written: String {
        lines("event.close != nil", "event.close.modified == YES", #"target_path BEGINSWITH "<folder>""#)
    }

    /// - Parameter clauses: A predicate's clauses.
    /// - Returns: The clauses one a line, joined with AND, as the builder writes them.
    private static func lines(_ clauses: String...) -> String {
        clauses.joined(separator: "\nAND ")
    }
}
