//
//  IndicatorRuleSection.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/9/26.
//

import SwiftUI
import SutroESFramework


// MARK: - Rule section
/// The indicator editor's rule part: one Rule card with the Kind control and the picked kind's settings, a sequence's
/// steps as a list among them (``SequenceEditor``), and a threshold's count (``ThresholdFields``). Under it, the rule
/// in a plain sentence, and why the Security Extension can't run a kind when it can't. Then the predicate: a rule on
/// one event's, a threshold's, or a sequence's step selected in the list. The Kind control's segment for a kind the
/// Security Extension can't run is off, and its help says why. Each kind keeps what was written in it
/// (``IndicatorRuleDraft``).
struct IndicatorRuleSection: View {
    @Binding var draft: IndicatorRuleDraft
    let context: RuleContext
    /// Does the Security Extension run a kind of rule (``IndicatorEngine/runs(_:)``)?
    let runs: (IndicatorRuleDraft.Kind) -> Bool
    /// The main window's queries, for each step's matches, or `nil` with no main window.
    var model: EventQueryModel?
    /// Are any events recorded, for Choose Representative Event? Counted as the editor opens and as a window
    /// becomes key, not as events arrive.
    @State private var anyRecorded = true

    var body: some View {
        let context = context.recording(anyRecorded)
        Section {
            LabeledContent("Kind") {
                SegmentedSwitch(segments: IndicatorRuleDraft.Kind.allCases.map { ($0, $0.title) },
                                selection: draft.kind, label: "Kind",
                                refusal: { draft.canPick($0, runs: runs) ? nil : draft.kindNotice(runs: runs) }) {
                    draft.select($0, runs: runs)
                }
                .fixedSize()
                .disabled(!context.canChange)
            }
            switch draft.kind {
            case .event: EmptyView()
            case .sequence: SequenceEditor(draft: $draft, context: context, model: model)
            case .threshold: ThresholdFields(draft: $draft, context: context)
            }
        } header: {
            Text("Rule")
        } footer: {
            VStack(alignment: .leading, spacing: 4) {
                Text(draft.plainSummary)
                if context.canChange, let notice = draft.kindNotice(runs: runs) { Text(notice) }
            }
            .foregroundStyle(.secondary)
        }
        .onAppear(perform: countRecorded)
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didBecomeKeyNotification)) { _ in
            countRecorded()
        }
        switch draft.kind {
        case .event:
            RulePredicateSection(title: "Predicate", target: .event, draft: $draft, context: context)
        case .sequence:
            SequenceStepSection(draft: $draft, context: context)
        case .threshold:
            RulePredicateSection(title: "Each event matches", target: .threshold, draft: $draft, context: context)
        }
    }

    /// Count whether any events are recorded.
    private func countRecorded() {
        anyRecorded = RepresentativeEvent.anyRecorded
    }
}


// MARK: - Predicate section
/// A section that edits one predicate, a rule on one event's or a threshold's: the predicate, with Choose
/// Representative Event in its top row, then what's wrong with the rule.
struct RulePredicateSection: View {
    let title: String
    /// Which of the draft's predicates it edits.
    let target: IndicatorRuleDraft.PredicateTarget
    @Binding var draft: IndicatorRuleDraft
    let context: RuleContext

    var body: some View {
        Section(title) {
            PredicateField(text: $draft[dynamicMember: \.[predicate: target]], collections: context.collections) {
                ChooseEventButton(target: target, context: context)
            }
            .disabled(!context.canChange)
            RuleProblems(check: context.check)
        }
    }
}

/// Choose Representative Event, small and borderless in a predicate's top row. It's off while no events are recorded,
/// and its help says to record some.
struct ChooseEventButton: View {
    /// The predicate it writes.
    let target: IndicatorRuleDraft.PredicateTarget
    let context: RuleContext

    var body: some View {
        RepresentativeEventButton(target: target, choose: context.chooseEvent)
            .buttonStyle(.borderless)
            .controlSize(.small)
            .disabled(!context.anyRecorded)
            .help(context.anyRecorded ? "Start the predicate from a recorded event"
                  : "Record some events or open a trace first.")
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
    /// Are any events recorded to choose from?
    var anyRecorded = true

    /// - Parameter anyRecorded: Are any events recorded?
    /// - Returns: The context, saying so.
    func recording(_ anyRecorded: Bool) -> RuleContext {
        var context = self
        context.anyRecorded = anyRecorded
        return context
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

    /// The color of the Security Extension's problem: red when it keeps the rule from being saved, else orange.
    var sensorColor: Color {
        blocks ? .red : .orange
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
            ProblemLine(text: "\(lead): \(sensorProblem)", color: check.sensorColor)
        }
    }
}
