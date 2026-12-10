//
//  IndicatorRuleSection.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/9/26.
//

import SwiftUI
import SutroESFramework


// MARK: - Rule section
/// The indicator editor's rule part: the Kind control in a section of its own, then the picked kind's sections. A rule
/// on one event is its predicate, a sequence its settings and steps (``SequenceEditor``), and a threshold its count
/// and the predicate each event matches (``ThresholdFields``). The Kind control refuses a kind the Security Extension
/// can't run, and a line under it says why. Each kind keeps what was written in it (``IndicatorRuleDraft``).
struct IndicatorRuleSection: View {
    @Binding var draft: IndicatorRuleDraft
    let context: RuleContext
    /// Does the Security Extension run a kind of rule (``IndicatorEngine/runs(_:)``)?
    let runs: (IndicatorRuleDraft.Kind) -> Bool
    /// How many times the Kind control was refused a kind. Each refusal draws it again on the kind it kept, as a
    /// segment can't be disabled.
    @State private var refusals = 0

    var body: some View {
        Section {
            Picker("Kind", selection: kind) {
                ForEach(IndicatorRuleDraft.Kind.allCases, id: \.self) { Text($0.title).tag($0) }
            }
            .pickerStyle(.segmented)
            .id(refusals)
            .disabled(!context.canChange)
        } footer: {
            if context.canChange, let notice = draft.kindNotice(runs: runs) {
                Text(notice).foregroundStyle(.secondary)
            }
        }
        switch draft.kind {
        case .event:
            RulePredicateSection(title: "Predicate", target: .event, draft: $draft, context: context)
        case .sequence:
            SequenceEditor(draft: $draft, context: context)
        case .threshold:
            ThresholdFields(draft: $draft, context: context)
        }
    }

    /// The Kind control's choice. A kind the Security Extension can't run is refused
    /// (``IndicatorRuleDraft/select(_:runs:)``).
    private var kind: Binding<IndicatorRuleDraft.Kind> {
        Binding { draft.kind } set: { kind in
            if !draft.select(kind, runs: runs) { refusals += 1 }
        }
    }
}


// MARK: - Predicate section
/// A section that edits one predicate, a rule on one event's or a threshold's: the predicate, what's wrong with the
/// rule, and Choose Representative Event, which starts the predicate from a recorded event. The footer says how the
/// kind tags events.
struct RulePredicateSection: View {
    let title: String
    /// Which of the draft's predicates it edits.
    let target: IndicatorRuleDraft.PredicateTarget
    @Binding var draft: IndicatorRuleDraft
    let context: RuleContext

    var body: some View {
        Section {
            PredicateField(text: $draft[dynamicMember: \.[predicate: target]], collections: context.collections)
                .disabled(!context.canChange)
            RuleProblems(check: context.check)
            RepresentativeEventButton(target: target, choose: context.chooseEvent)
                .disabled(!context.canChange)
        } header: {
            Text(title)
        } footer: {
            Text(draft.kind.footer).foregroundStyle(.secondary)
        }
    }
}


// MARK: - Context
/// What every part of the rule editor reads besides the draft.
struct RuleContext {
    /// What's wrong with the rule.
    let check: RuleCheck
    /// The Mac's collections, which its predicates color, complete and expand.
    let collections: IndicatorCollections
    /// May the Mac's indicators be changed?
    let canChange: Bool
    /// Opens Choose Representative Event for one of the draft's predicates.
    let chooseEvent: (IndicatorRuleDraft.PredicateTarget) -> Void
}

extension Indicator.Rule.Kind {
    /// What the editor says under the rule's last section: how a rule of the kind tags events.
    var footer: String {
        switch self {
        case .event:
            "Matched on each event's record, one event at a time. Tab completes a key or moves to the next field."
        case .sequence:
            "The Security Extension tags only the event that completes the sequence."
        case .threshold:
            "The Security Extension tags only the event whose match reaches the count, not the matches before it."
        }
    }
}


// MARK: - Problems
/// What's wrong with an indicator's rule as it's edited, for the lines under it and for Save.
struct RuleCheck {
    /// Why it can't be used, or `nil` when it can: a field past its limit, such as a technique that isn't one, which
    /// the Security Extension refuses (``Indicator/limitProblem``), or the rule's (``Indicator/problem(with:)``).
    let problem: String?
    /// Why the Security Extension can't run it, or `nil` when it can or the rule has a problem already.
    let sensorProblem: String?
    /// Does that keep it from being saved? Every indicator runs in the Security Extension, so a rule it can't run
    /// isn't saved. The rule the indicator already had stays, as a set saved by Mac Monitor 3.1 may hold one.
    let blocks: Bool

    /// - Parameters:
    ///   - indicator: The indicator as it's edited.
    ///   - collections: The Mac's collections, which its predicates' uses are expanded with.
    ///   - opened: The rule it had when the editor opened.
    init(_ indicator: Indicator, collections: IndicatorCollections, opened: Indicator.Rule) {
        problem = indicator.limitProblem ?? indicator.problem(with: collections)
        sensorProblem = problem == nil ? indicator.sensorProblem(with: collections) : nil
        blocks = sensorProblem != nil && indicator.rule != opened
    }
}

/// The lines under a rule: why it can't be used in red, and why the Security Extension can't run it, in red when that
/// keeps it from being saved and in orange when it doesn't.
struct RuleProblems: View {
    let check: RuleCheck

    var body: some View {
        if let problem = check.problem {
            ProblemLine(text: problem)
        }
        if let sensorProblem = check.sensorProblem {
            let lead = check.blocks ? "The Security Extension can't run it" : "Not run by the Security Extension"
            ProblemLine(text: "\(lead): \(sensorProblem)", color: check.blocks ? .red : .orange)
        }
    }
}
