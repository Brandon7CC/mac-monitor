//
//  RulePredicateField.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/11/26.
//

import SwiftUI
import SutroESFramework


// MARK: - Rule predicate
/// One of the rule's predicates as rows of the Rule card: a rule on one event's, a threshold's, or a sequence's step's.
/// While it's empty it's a question with Add Condition and Start from an Event (``RuleEmptyState``). Add Condition
/// opens the predicate field with one builder row. Once the field shows it stays, so clearing it to retype keeps the
/// focus. Under the field, what's wrong with it: the rule's problems for a rule on one event or a threshold, once
/// something is written, and a step's own problems for a step.
struct RulePredicateField: View {
    /// Which of the draft's predicates it edits.
    let target: IndicatorRuleDraft.PredicateTarget
    /// What its top row says before its buttons, such as "Matches events where", or `nil` for none.
    let lead: String?
    @Binding var draft: IndicatorRuleDraft
    let context: RuleContext
    /// Has the field shown? Add Condition shows it, as does a predicate written some other way.
    @State private var revealed = false

    var body: some View {
        let isEmpty = draft[predicate: target].trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        if isEmpty && !revealed {
            RuleEmptyState(target: target, context: context) { revealed = true }
        } else {
            PredicateField(text: $draft[dynamicMember: \.[predicate: target]], collections: context.collections) {
                if let lead { Text(lead).foregroundStyle(.secondary) }
                ChooseEventButton(target: target, context: context)
            }
            .disabled(!context.canChange)
            .onAppear { revealed = true }
        }
        switch target {
        case .event, .threshold:
            if !isEmpty { RuleProblems(check: context.check) }
        case .step(let id):
            let problems = draft.problems(of: id, collections: context.collections)
            if let predicate = problems.predicate {
                ProblemLine(text: predicate)
            } else if let sensor = problems.sensor {
                ProblemLine(text: "The Security Extension can't run it: \(sensor)", color: context.check.sensorColor)
            }
        }
    }
}


// MARK: - Empty state
/// What an empty predicate shows: which events it's about, as a question, how to start, and Add Condition and Start
/// from an Event, in a dashed outline. A Mac whose indicators can't be changed only says there's no condition yet.
struct RuleEmptyState: View {
    let target: IndicatorRuleDraft.PredicateTarget
    let context: RuleContext
    /// Opens the predicate field.
    let add: () -> Void

    var body: some View {
        VStack(spacing: 6) {
            Text(context.canChange ? question : "No condition yet.").font(.headline)
            if context.canChange {
                Text("Add a condition, or start from an event you recorded and keep the facts you want.")
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                HStack(spacing: 10) {
                    Button(action: add) {
                        // Its own size, or macOS 13 cuts the title short.
                        Label { Text("Add Condition").fixedSize() } icon: { Image(systemName: "plus") }
                    }
                    ChooseEventButton(target: target, context: context, controlSize: .regular)
                }
                .buttonStyle(.bordered)
                .padding(.top, 4)
            }
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 12)
        .padding(.horizontal, 8)
        .background(RoundedRectangle(cornerRadius: 8)
            .strokeBorder(.separator, style: StrokeStyle(lineWidth: 1, dash: [4])))
    }

    /// The question it asks, for the kind of predicate.
    private var question: String {
        switch target {
        case .event: "Which events should it mark?"
        case .threshold: "Which events should it count?"
        case .step: "Which event makes this step?"
        }
    }
}


// MARK: - Start from an Event
/// Start from an Event, bordered, small in a predicate's top row and regular in its empty state. It's off while no
/// events are recorded, and its help says to record some.
struct ChooseEventButton: View {
    /// The predicate it writes.
    let target: IndicatorRuleDraft.PredicateTarget
    let context: RuleContext
    var controlSize: ControlSize = .small

    var body: some View {
        RepresentativeEventButton(target: target, choose: context.chooseEvent)
            .buttonStyle(.bordered)
            .controlSize(controlSize)
            .disabled(!context.anyRecorded)
            .help(context.anyRecorded ? "Start the predicate from a recorded event"
                  : "Record some events or open a trace first.")
    }
}
