//
//  SequenceEditor.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/9/26.
//

import SwiftUI
import SutroESFramework


// MARK: - Sequence editor
/// A sequence's settings and steps, as rows of the Rule card under Kind: Order, Within, All steps in, and At least for
/// a sequence in any order, each kept within a sequence's limits. Then its steps as a list, a row each
/// (``SequenceStepRow``), with Add Step under them, which adds a step and selects it. The selected step opens below
/// the card (``SequenceStepSection``). Last, what's wrong with the sequence's shape, in the editor's words. A step's
/// own problems show in its section, and as a mark on its row.
struct SequenceEditor: View {
    @Binding var draft: IndicatorRuleDraft
    let context: RuleContext
    /// The main window's queries, for each step's matches, or `nil` with no main window.
    let model: EventQueryModel?
    /// The step whose deletion is being asked about.
    @State private var deleting: UUID?

    var body: some View {
        Group {
            Picker("Order", selection: $draft.sequence.order) {
                Text("In order").tag(IndicatorSequence.Order.ordered)
                Text("In any order").tag(IndicatorSequence.Order.unordered)
            }
            .pickerStyle(.segmented)
            WithinField(window: $draft.sequenceWithin, limits: IndicatorSequence.Limits.within)
            ScopePicker(draft: $draft, list: .sequence, event: nil)
            if draft.sequence.order == .unordered {
                LabeledContent("At least") {
                    HStack(spacing: 6) {
                        Text("\(draft.sequence.atLeast) of \(draft.steps.count) steps").monospacedDigit()
                        Stepper("At least", value: $draft.sequence.atLeast, in: draft.atLeastRange).labelsHidden()
                    }
                }
            }
        }
        .disabled(!context.canChange)
        ForEach(Array(draft.steps.enumerated()), id: \.element.id) { index, step in
            SequenceStepRow(draft: $draft, id: step.id, number: index + 1, context: context, model: model) {
                ask(toDelete: $0)
            }
        }
        Button {
            draft.addStep()
        } label: {
            Label("Add Step", systemImage: "plus")
        }
        .buttonStyle(.borderless)
        .disabled(!context.canChange || !draft.canAddStep)
        .help(draft.canAddStep ? "Add a step, and open it" : "A sequence has at most 8 steps.")
        .stepDeletion($deleting, draft: $draft)
        shapeProblems
    }

    /// What's wrong with the sequence's shape. The rule's problem shows here while the selected step's section shows
    /// none, so a problem in a step that isn't open is said here as well as marked on its row.
    @ViewBuilder private var shapeProblems: some View {
        if let problem = draft.sequenceProblem {
            ProblemLine(text: problem)
        } else if !selectedShowsProblem {
            RuleProblems(check: context.check)
        }
    }

    /// Does the selected step's section show a problem, its links' included?
    private var selectedShowsProblem: Bool {
        guard let id = draft.focusedStepID else { return false }
        let problems = draft.problems(of: id, collections: context.collections)
        return !problems.isEmpty || problems.sensor != nil
    }

    /// Delete a step, after asking when it has a predicate or links (``IndicatorRuleDraft/asksBeforeDeleting(_:)``).
    ///
    /// - Parameter id: The step's id.
    private func ask(toDelete id: UUID) {
        if draft.asksBeforeDeleting(id) { deleting = id } else { draft.deleteStep(id) }
    }
}


// MARK: - Step actions
/// Move Up, Move Down and Delete Step, as a step's row's context menu and its section's menu list them. Up and Down
/// are off where a step would come before a step it links to, and Delete is off while the sequence has its fewest
/// steps. Each names the step for VoiceOver.
struct StepActions: View {
    @Binding var draft: IndicatorRuleDraft
    let id: UUID
    let canChange: Bool
    /// Deletes the step, or asks first.
    let delete: (UUID) -> Void

    var body: some View {
        let title = draft.title(of: id)
        Button("Move Up") { draft.move(id, .up) }
            .disabled(!canChange || !draft.canMove(id, .up))
            .accessibilityLabel("Move \(title) up")
        Button("Move Down") { draft.move(id, .down) }
            .disabled(!canChange || !draft.canMove(id, .down))
            .accessibilityLabel("Move \(title) down")
        Divider()
        Button("Delete Step…", role: .destructive) { delete(id) }
            .disabled(!canChange || !draft.canDeleteStep)
            .accessibilityLabel("Delete \(title)")
    }
}

extension View {
    /// Ask before deleting a step: Delete, in red, removes it and the links that name it, which the message lists.
    ///
    /// - Parameters:
    ///   - deleting: The step asked about, or `nil` while nothing is.
    ///   - draft: The draft that holds it.
    /// - Returns: The view, with the question.
    func stepDeletion(_ deleting: Binding<UUID?>, draft: Binding<IndicatorRuleDraft>) -> some View {
        let id = deleting.wrappedValue
        let shown = Binding { id != nil } set: { if !$0 { deleting.wrappedValue = nil } }
        let title = id.map { draft.wrappedValue.title(of: $0) } ?? ""
        return confirmationDialog("Delete \(title)?", isPresented: shown,
                                  titleVisibility: .visible) {
            Button("Delete", role: .destructive) { if let id { draft.wrappedValue.deleteStep(id) } }
        } message: {
            Text(id.map { draft.wrappedValue.deletionNote(of: $0) } ?? "")
        }
    }
}
