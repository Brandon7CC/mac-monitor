//
//  StepLinks.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/10/26.
//

import SwiftUI
import SutroESFramework


// MARK: - Links
/// A step's links to earlier steps, each a sentence: Same, a key path, as, an earlier step, and minus. Then Link to an
/// Earlier Step, for a later step of a sequence in order, which adds one and puts the keyboard in its key path. A
/// link's problem shows under it once it has a key path, or once typing in it has ended.
struct StepLinks: View {
    @Binding var draft: IndicatorRuleDraft
    /// The step's id.
    let id: UUID
    let context: RuleContext
    /// The link just added, whose key path takes the keyboard as it appears.
    @State private var added: UUID?
    /// The links whose typing has ended, which may show an empty link's problem.
    @State private var ended: Set<UUID> = []

    var body: some View {
        let step = draft[step: id]
        let event = KeyPathChoices.event(inText: step.predicate)
        ForEach(step.joins) { join in
            LinkRow(join: binding(of: join), earlier: draft.earlierSteps(than: id), steps: draft.steps, event: event,
                    focuses: join.id == added, ended: { ended.insert(join.id) }) {
                draft.removeJoin(join.id, from: id)
            }
            if let problem = draft.linkProblem(join.id, in: id),
               !join.field.isEmpty || ended.contains(join.id) {
                ProblemLine(text: problem)
            }
        }
        if draft.sequence.order == .ordered, draft.steps.first?.id != id {
            Button {
                if draft.addJoin(to: id) { added = draft[step: id].joins.last?.id }
            } label: {
                Label("Link to an Earlier Step", systemImage: "plus")
            }
            .buttonStyle(.borderless)
            .disabled(!draft.canAddJoin(to: id))
            .help(draft.canAddJoin(to: id) ? "Match only events that share a key path with an earlier step's event"
                  : "A step has at most \(IndicatorSequence.Limits.joins) links.")
        }
    }

    /// - Parameter join: One of the step's links.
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


// MARK: - Link row
/// A link as a sentence: Same, the key path on this step's event, as, and the earlier step, then minus. The earlier
/// step's key path is the same one, and typing the first types it too, until the link is unfolded to give it a key
/// path of its own. Folding it again makes it the same. Only the key paths are monospaced.
private struct LinkRow: View {
    @Binding var join: IndicatorRuleDraft.Join
    /// The steps before the link's step, which it can name.
    let earlier: [IndicatorRuleDraft.Step]
    /// Every step, to name one the link holds that isn't earlier.
    let steps: [IndicatorRuleDraft.Step]
    /// The event of this step's predicate, whose key paths its list offers first.
    let event: String?
    /// Does its key path take the keyboard as it appears?
    let focuses: Bool
    /// Told when typing in its key path ends.
    let ended: () -> Void
    let remove: () -> Void
    /// Was it unfolded while its key paths were the same?
    @State private var unfolded = false

    var body: some View {
        let options = self.options
        let earlierName = options.first { $0.id == join.step }?.name ?? "the earlier step"
        DisclosureGroup(isExpanded: isDifferent) {
            LabeledContent("Key path on \(earlierName)") {
                KeyPathTextField(text: $join.stepField, event: earlierEvent, label: "Key path on \(earlierName)")
            }
        } label: {
            HStack(spacing: 6) {
                Text("Same")
                KeyPathTextField(text: field, event: event, focuses: focuses, ended: ended)
                Text("as")
                Picker("Earlier step", selection: $join.step) {
                    ForEach(options.indices, id: \.self) { index in
                        Text(options[index].name).tag(options[index].id)
                    }
                }
                .labelsHidden()
                .fixedSize()
                RowButton(symbol: "minus", help: "Remove the link to \(earlierName)", action: remove)
            }
        }
        .help("Unfold to compare a different key path on \(earlierName)")
    }

    /// Does the earlier step's key path show? While it's another key path, or once unfolded. Folding makes it the
    /// same as this step's.
    private var isDifferent: Binding<Bool> {
        Binding { unfolded || join.stepField != join.field } set: { shows in
            unfolded = shows
            if !shows { join.stepField = join.field }
        }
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

    /// The event of the earlier step's predicate, whose key paths its list offers first.
    private var earlierEvent: String? {
        steps.first { $0.id == join.step }.flatMap { KeyPathChoices.event(inText: $0.predicate) }
    }

    /// The steps the popup offers: the earlier ones, and the one the link names when it isn't one of them, as a rule
    /// that can't be used may have.
    private var options: [(id: UUID?, name: String)] {
        let offered = earlier.map { (id: Optional($0.id), name: $0.name) }
        guard !earlier.contains(where: { $0.id == join.step }) else { return offered }
        return offered + [(join.step, steps.first { $0.id == join.step }?.name ?? "No such step")]
    }
}
