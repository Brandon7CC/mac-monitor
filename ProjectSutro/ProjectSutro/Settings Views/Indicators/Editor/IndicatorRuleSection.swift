//
//  IndicatorRuleSection.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/9/26.
//

import SwiftUI
import CoreData
import SutroESFramework


// MARK: - Rule section
/// The indicator editor's rule part: one Rule card headed with the rule in a plain sentence. It holds the Kind control,
/// the picked kind's settings and predicate, and last what the predicate in focus finds (``RulePreview``). A rule on
/// one event has its predicate (``RulePredicateField``). A sequence has its settings and its steps as a list
/// (``SequenceEditor``), and the selected step opens below the card (``SequenceStepSection``). A threshold has its
/// count (``ThresholdFields``), then the predicate each event it counts matches. The Kind control's segment for a
/// kind the Security Extension can't run is off, and its help says why. Each kind keeps what was written in it
/// (``IndicatorRuleDraft``).
struct IndicatorRuleSection: View {
    @Binding var draft: IndicatorRuleDraft
    let context: RuleContext
    /// Does the Security Extension run a kind of rule (``IndicatorEngine/runs(_:)``)?
    let runs: (IndicatorRuleDraft.Kind) -> Bool
    /// The main window's queries, for each step's matches and the preview, or `nil` with no main window.
    var model: EventQueryModel?
    /// The indicator as it's edited, which the preview checks the predicate in focus with.
    let indicator: Indicator
    /// The event Start from an Event picked for the predicate in focus, which the preview says it includes or not, or
    /// `nil` for none.
    let source: NSManagedObjectID?
    /// The indicators the preview says already mark what it finds, or `nil` to say nothing.
    let overlap: PreviewOverlap?
    /// Are any events recorded, for Start from an Event? Counted as the editor opens and as a window becomes key,
    /// not as events arrive.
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
            .firstInCard()
            switch draft.kind {
            case .event:
                RulePredicateField(target: .event, lead: "Matches events where", draft: $draft, context: context)
            case .sequence:
                SequenceEditor(draft: $draft, context: context, model: model)
            case .threshold:
                ThresholdFields(draft: $draft, context: context)
                RulePredicateField(target: .threshold, lead: "Each event matches", draft: $draft, context: context)
            }
            RulePreview(draft: draft, indicator: indicator, collections: context.collections, model: model,
                        source: source, overlap: overlap)
        } header: {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text("Rule")
                Text(draft.plainSummary).fontWeight(.regular).foregroundStyle(.secondary)
            }
            .firstInCard()
        } footer: {
            if context.canChange, let notice = draft.kindNotice(runs: runs) {
                Text(notice).foregroundStyle(.secondary).firstInCard()
            }
        }
        .onAppear(perform: countRecorded)
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didBecomeKeyNotification)) { _ in
            countRecorded()
        }
        if draft.kind == .sequence {
            SequenceStepSection(draft: $draft, context: context)
        }
    }

    /// Count whether any events are recorded.
    private func countRecorded() {
        anyRecorded = RepresentativeEvent.anyRecorded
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
    /// Opens Start from an Event for one of the draft's predicates.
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
