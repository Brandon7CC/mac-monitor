//
//  SequenceStepSection.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/9/26.
//

import SwiftUI
import SutroESFramework


// MARK: - Step section
/// One step of a sequence in the editor, as a section headed Step and its place, with buttons that move it up and
/// down and delete it. It holds the step's name, its predicate with Choose Representative Event, and the fields its
/// event shares with earlier steps' events: Same as an earlier step, a row each, with plus to add one. Up and Down
/// are off where a step would come before a step it joins, and Delete is off while the sequence has its fewest steps.
struct SequenceStepSection: View {
    @Binding var draft: IndicatorRuleDraft
    /// The step's id in the draft.
    let id: UUID
    /// Its place in the sequence, from 1.
    let number: Int
    let context: RuleContext

    var body: some View {
        let step = draft[step: id]
        Section {
            TextField("Name", text: $draft[dynamicMember: \.[step: id].name], prompt: Text("download"))
            PredicateField(text: $draft[dynamicMember: \.[predicate: .step(id)]], collections: context.collections,
                           height: 100)
            RepresentativeEventButton(target: .step(id), choose: context.chooseEvent)
            if !step.joins.isEmpty || draft.canAddJoin(to: id) {
                LabeledContent("Same as an earlier step") {
                    RowButton(symbol: "plus", help: "Add a field shared with an earlier step") {
                        draft.addJoin(to: id)
                    }
                    .disabled(!draft.canAddJoin(to: id))
                }
                ForEach(step.joins) { join in
                    JoinRow(join: binding(of: join), earlier: draft.earlierSteps(than: id), steps: draft.steps) {
                        draft.removeJoin(join.id, from: id)
                    }
                }
            }
        } header: {
            HStack(spacing: 10) {
                Text("Step \(number)")
                Spacer()
                RowButton(symbol: "arrow.up", help: "Move the step up") { draft.move(id, .up) }
                    .disabled(!context.canChange || !draft.canMove(id, .up))
                RowButton(symbol: "arrow.down", help: "Move the step down") { draft.move(id, .down) }
                    .disabled(!context.canChange || !draft.canMove(id, .down))
                RowButton(symbol: "trash", help: "Delete the step") { draft.deleteStep(id) }
                    .disabled(!context.canChange || !draft.canDeleteStep)
            }
        }
        .disabled(!context.canChange)
    }

    /// - Parameter join: One of the step's joins.
    /// - Returns: A binding to it by its id, which reads it as it was and takes no change once it's removed.
    private func binding(of join: IndicatorRuleDraft.Join) -> Binding<IndicatorRuleDraft.Join> {
        Binding {
            draft[step: id].joins.first { $0.id == join.id } ?? join
        } set: { changed in
            guard let index = draft[step: id].joins.firstIndex(where: { $0.id == join.id }) else { return }
            draft[step: id].joins[index] = changed
        }
    }
}


// MARK: - Join row
/// A field a step's event shares with an earlier step's event: the key path on this step's event, `==`, the earlier
/// step, its key path, and minus, which removes it. While both key paths are the same, typing the first types the
/// second too.
private struct JoinRow: View {
    @Binding var join: IndicatorRuleDraft.Join
    /// The steps before the join's step, which it can name.
    let earlier: [IndicatorRuleDraft.Step]
    /// Every step, to name one the join holds that isn't earlier.
    let steps: [IndicatorRuleDraft.Step]
    let remove: () -> Void

    var body: some View {
        let options = self.options
        HStack(spacing: 6) {
            TextField("Key path", text: field, prompt: Text("target_path")).labelsHidden()
            Text("==").foregroundStyle(.secondary)
            Picker("Earlier step", selection: $join.step) {
                ForEach(options.indices, id: \.self) { index in
                    Text(options[index].name).tag(options[index].id)
                }
            }
            .labelsHidden()
            .fixedSize()
            Text(".").foregroundStyle(.secondary)
            TextField("Earlier step's key path", text: $join.stepField, prompt: Text("target_path")).labelsHidden()
            RowButton(symbol: "minus", help: "Remove the shared field", action: remove)
        }
        .font(.callout.monospaced())
    }

    /// The key path on this step's event. While the earlier step's is the same, it follows.
    private var field: Binding<String> {
        Binding { join.field } set: { text in
            var changed = join
            if changed.stepField == changed.field { changed.stepField = text }
            changed.field = text
            join = changed
        }
    }

    /// The steps the popup offers: the earlier ones, and the one the join names when it isn't one of them, as a rule
    /// that can't be used may have.
    private var options: [(id: UUID?, name: String)] {
        let offered = earlier.map { (id: Optional($0.id), name: $0.name) }
        guard !earlier.contains(where: { $0.id == join.step }) else { return offered }
        return offered + [(join.step, steps.first { $0.id == join.step }?.name ?? "No such step")]
    }
}
