//
//  EventFactSheet.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/11/26.
//

import SwiftUI
import CoreData
import SutroESFramework


// MARK: - Sheet
/// Start from an Event, on the indicator editor's window: the recorded events and their facts (``EventFactPicker``),
/// then Cancel and Choose. One event's facts write the predicate it was opened for. Several events' write the
/// sequence's steps, while the Security Extension runs sequences. Choose asks first when it would replace a predicate
/// or steps already written, then hands back what was chosen.
struct EventFactSheet: View {
    /// The events selected as it opens, by their ids.
    let start: [UUID]
    /// The predicate one event's facts write.
    let target: IndicatorRuleDraft.PredicateTarget
    @Binding var draft: IndicatorRuleDraft
    /// Does the Security Extension run a kind of rule (``IndicatorEngine/runs(_:)``)?
    let runs: (IndicatorRuleDraft.Kind) -> Bool
    let model: EventQueryModel?
    let collections: IndicatorCollections
    /// The indicators that may already mark what one event's facts find, or `nil` for none.
    let overlap: PreviewOverlap?
    /// Takes what was chosen, once it's written into the draft.
    let chosen: (EventFactChoice) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var choice: EventFactChoice?
    /// What was chosen, while asking to replace what's written.
    @State private var replacing: EventFactChoice?

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text("Start from an Event").font(.headline).padding([.horizontal, .top], 16)
            EventFactPicker(start: start, model: model, collections: collections, overlap: overlap, choice: $choice)
                .padding(16)
            Divider()
            HStack {
                if let blocker {
                    Text(blocker).foregroundStyle(.secondary).lineLimit(2).help(blocker)
                }
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Choose") { choice.map(pick) }
                    .keyboardShortcut(.defaultAction)
                    .disabled(choice == nil || blocker != nil)
                    .help(blocker ?? "")
            }
            .padding(12)
        }
        .frame(minWidth: 760, idealWidth: 820, minHeight: 560, idealHeight: 660)
        .confirmationDialog(question.title, isPresented: Binding { replacing != nil } set: { shown in
            if !shown { replacing = nil }
        }) {
            Button("Replace", role: .destructive) { replacing.map(finish) }
        } message: {
            Text(question.message)
        }
    }

    /// Why a sequence can't be chosen: the Security Extension doesn't run them. `nil` otherwise.
    private var blocker: String? {
        guard case .sequence = choice, !draft.canPick(.sequence, runs: runs) else { return nil }
        return draft.kindNotice(runs: runs)
    }

    /// What replacing asks, for the choice.
    private var question: (title: String, message: String) {
        if case .sequence = replacing {
            return ("Replace the steps?", "The sequence's steps are replaced by the events you picked.")
        }
        return ("Replace the predicate?", "The predicate written is replaced by the facts you picked.")
    }

    /// Choose, asking first when it replaces what's written.
    ///
    /// - Parameter choice: What was chosen.
    private func pick(_ choice: EventFactChoice) {
        let isWritten = { (predicate: String) in !predicate.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
        let replaces = switch choice {
        case .predicate: isWritten(draft[predicate: target])
        case .sequence: draft.steps.contains { isWritten($0.predicate) }
        }
        if replaces { replacing = choice } else { finish(choice) }
    }

    /// Write the choice into the draft, hand it back, and close.
    ///
    /// - Parameter choice: What was chosen.
    private func finish(_ choice: EventFactChoice) {
        switch choice {
        case .predicate(let predicate, _, _): draft[predicate: target] = predicate
        case .sequence(let sequence, _, _): draft.take(sequence)
        }
        chosen(choice)
        dismiss()
    }
}
