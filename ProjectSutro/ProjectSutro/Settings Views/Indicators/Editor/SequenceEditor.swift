//
//  SequenceEditor.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/9/26.
//

import SwiftUI
import SutroESFramework


// MARK: - Sequence editor
/// A sequence indicator's rule in the editor: its settings in a Sequence section, then each step in a section of its
/// own, in order (``SequenceStepSection``), then Add Step and what's wrong with the rule. The settings are Order,
/// Within, Every step shares, and At least for a sequence in any order. Each is kept within a sequence's limits.
struct SequenceEditor: View {
    @Binding var draft: IndicatorRuleDraft
    let context: RuleContext

    var body: some View {
        Section("Sequence") {
            Picker("Order", selection: $draft.sequence.order) {
                Text("In order").tag(IndicatorSequence.Order.ordered)
                Text("In any order").tag(IndicatorSequence.Order.unordered)
            }
            .pickerStyle(.segmented)
            WithinField(window: $draft.sequenceWithin, limits: IndicatorSequence.Limits.within)
            KeyPathList(draft: $draft, list: .sequence)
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
            SequenceStepSection(draft: $draft, id: step.id, number: index + 1, context: context)
        }
        Section {
            Button("Add Step") { draft.addStep() }
                .disabled(!context.canChange || !draft.canAddStep)
            RuleProblems(check: context.check)
        } footer: {
            Text(draft.kind.footer).foregroundStyle(.secondary)
        }
    }
}
