//
//  SequenceStepSection.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/9/26.
//

import SwiftUI
import SutroESFramework


// MARK: - Step section
/// The step selected in the Rule card's list, open below it in a section headed with its badge and name, Then before
/// a later step of a sequence in order and And in any order, and a menu that moves and deletes it. It holds the step's
/// name, its predicate with Choose Representative Event, and its links to earlier steps (``StepLinks``). Each problem
/// shows under what it's about: the name's under the name, the predicate's under the predicate.
struct SequenceStepSection: View {
    @Binding var draft: IndicatorRuleDraft
    let context: RuleContext
    /// The step whose deletion is being asked about.
    @State private var deleting: UUID?

    var body: some View {
        if let id = draft.focusedStepID {
            let problems = draft.problems(of: id, collections: context.collections)
            Section {
                TextField("Name", text: $draft[dynamicMember: \.[step: id].name], prompt: Text("download"))
                if let name = problems.name { ProblemLine(text: name) }
                PredicateField(text: $draft[dynamicMember: \.[predicate: .step(id)]],
                               collections: context.collections) {
                    ChooseEventButton(target: .step(id), context: context)
                }
                .id(id)
                if let predicate = problems.predicate {
                    ProblemLine(text: predicate)
                } else if let sensor = problems.sensor {
                    ProblemLine(text: "The Security Extension can't run it: \(sensor)",
                                color: context.check.sensorColor)
                }
                StepLinks(draft: $draft, id: id, context: context)
                if let links = problems.links { ProblemLine(text: links) }
            } header: {
                header(id)
            }
            .disabled(!context.canChange)
        }
    }

    /// - Parameter id: The step's id.
    /// - Returns: Its badge, its name after Then or And for a later step, and its menu.
    private func header(_ id: UUID) -> some View {
        let number = (draft.steps.firstIndex { $0.id == id } ?? 0) + 1
        let lead = number == 1 ? "" : draft.sequence.order == .ordered ? "Then " : "And "
        let title = draft.title(of: id)
        return HStack(spacing: 6) {
            StepBadge(number: number)
            Text(lead + title)
            Spacer()
            Menu {
                StepActions(draft: $draft, id: id, canChange: context.canChange) { id in
                    if draft.asksBeforeDeleting(id) { deleting = id } else { draft.deleteStep(id) }
                }
            } label: {
                Image(systemName: "ellipsis.circle")
            }
            .menuStyle(.button)
            .buttonStyle(.borderless)
            .menuIndicator(.hidden)
            .fixedSize()
            .help("Move or delete \(title)")
            .accessibilityLabel("Actions for \(title)")
        }
        .stepDeletion($deleting, draft: $draft)
    }
}
