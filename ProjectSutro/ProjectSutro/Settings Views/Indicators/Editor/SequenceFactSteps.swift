//
//  SequenceFactSteps.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/11/26.
//

import SwiftUI
import CoreData
import SutroESFramework


// MARK: - Steps from events
/// Several events as a sequence's steps: each numbered and folded under its title and time, the first open, holding its
/// facts to keep. After the first, Then, within: the window, which starts holding the gap between the first event and
/// the last. Then what the steps share: Same process or Same session where every event shares it, and each value a
/// later event shares with an earlier one. Last, what the last step finds on its own.
struct SequenceFactSteps: View {
    @Binding var sequence: IndicatorFactSequence
    /// The last event, which the preview says the last step includes.
    let source: NSManagedObjectID?
    let model: EventQueryModel?
    let collections: IndicatorCollections
    /// The steps unfolded, by index.
    @State private var open: Set<Int> = [0]
    /// The unit Within shows, which only its popup changes.
    @State private var unit: IndicatorWindow.Unit?

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            ForEach(sequence.steps.indices, id: \.self) { index in
                DisclosureGroup(isExpanded: unfolded(index)) {
                    EventFactRows(facts: $sequence.steps[index].facts, source: nil, model: model,
                                  collections: collections, showsPreview: false)
                        .padding(.top, 4)
                } label: {
                    HStack(spacing: 6) {
                        StepBadge(number: index + 1)
                        Text(sequence.steps[index].facts.title).fontWeight(.semibold)
                        Text(sequence.steps[index].time, format: .dateTime.hour().minute().second())
                            .foregroundStyle(.secondary).monospacedDigit()
                    }
                }
                if index == 0 { within }
            }
            Divider()
            shares
            if let problem = sequence.problem(with: collections) {
                ProblemLine(text: problem, color: .orange)
            }
            Divider()
            if let last = sequence.steps.last {
                EventFactPreview(predicate: last.facts.predicate, source: source, model: model,
                                 collections: collections)
                Text("\(last.name) matches on its own, not what the sequence tags.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    /// Then, within: the window in a number and a unit, and how far apart the events were.
    private var within: some View {
        let limits = IndicatorSequence.Limits.within
        let window = Binding {
            IndicatorWindow(seconds: sequence.within, in: unit)
        } set: { window in
            unit = window.unit
            sequence.within = window.seconds(within: limits)
        }
        return HStack(spacing: 10) {
            WithinField(title: "Then, within", window: window, limits: limits).fixedSize()
            Text(sequence.gapText).foregroundStyle(.secondary)
        }
        .padding(.leading, 20)
    }

    /// Steps share: Same process and Same session, one at most, then the links.
    @ViewBuilder
    private var shares: some View {
        Text("Steps share").font(.headline)
        share("Same process", scope: .process, isShared: sequence.sameProcess == true, note: sequence.processNote)
        share("Same session", scope: .session, isShared: sequence.sameSession == true, note: sequence.sessionNote)
        ForEach(sequence.links.indices, id: \.self) { index in
            let link = sequence.links[index]
            HStack(spacing: 10) {
                Toggle(isOn: $sequence.links[index].isTicked) {
                    VStack(alignment: .leading, spacing: 1) {
                        Text(link.label)
                        Text("Step \(link.step + 1)'s \(link.field), step \(link.earlier + 1)'s \(link.stepField)")
                            .font(.caption.monospaced()).foregroundStyle(.secondary)
                    }
                }
                .toggleStyle(.checkbox)
                Spacer()
                Text(link.value).font(.body.monospaced()).foregroundStyle(.secondary)
                    .lineLimit(1).truncationMode(.middle).help(link.value)
            }
        }
    }

    /// - Parameters:
    ///   - title: Its title.
    ///   - scope: The scope ticking it picks.
    ///   - isShared: Do the events share it?
    ///   - note: Why it can't be ticked, or `nil`.
    /// - Returns: A checkbox for a scope, off with its note when the events don't share it.
    private func share(_ title: String, scope: IndicatorRuleDraft.SameScope, isShared: Bool,
                       note: String?) -> some View {
        HStack(spacing: 10) {
            Toggle(title, isOn: Binding { sequence.scope == scope } set: { sequence.scope = $0 ? scope : .any })
                .toggleStyle(.checkbox)
                .disabled(!isShared)
            Spacer()
            if let note { Text(note).font(.caption).foregroundStyle(.secondary) }
        }
    }

    /// - Parameter index: A step's index.
    /// - Returns: Whether the step is unfolded, as its group's binding.
    private func unfolded(_ index: Int) -> Binding<Bool> {
        Binding { open.contains(index) } set: { isOpen in
            if isOpen { open.insert(index) } else { open.remove(index) }
        }
    }
}
