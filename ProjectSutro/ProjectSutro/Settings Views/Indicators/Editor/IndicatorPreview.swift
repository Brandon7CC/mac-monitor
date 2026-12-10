//
//  IndicatorPreview.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/9/26.
//

import SwiftUI
import SutroESFramework


// MARK: - Preview section
/// The indicator editor's Preview: what the predicate in focus finds among the events the main window shows. That's
/// a rule on one event's, a threshold's, or a sequence's step picked in the Step popup, which starts on the step last
/// edited. A threshold's and a step's say they're the events each matches on its own, not the events the rule tags.
struct RulePreviewSection: View {
    @Binding var draft: IndicatorRuleDraft
    /// The indicator as it's edited, which checks the predicate in focus.
    let indicator: Indicator
    /// The Mac's collections, which the predicate's uses are expanded with.
    let collections: IndicatorCollections
    /// The main window's queries, or `nil` with no main window.
    let model: EventQueryModel?

    var body: some View {
        if let target = draft.focus {
            if let note {
                Section {
                    rows(target)
                } header: {
                    Text("Preview")
                } footer: {
                    Text(note).foregroundStyle(.secondary)
                }
            } else {
                Section("Preview") { rows(target) }
            }
        }
    }

    /// What the Preview says under its rows, for a kind whose rule tags other than each match.
    private var note: String? {
        switch draft.kind {
        case .event: nil
        case .sequence: "Each event the step's predicate matches on its own, not the events the sequence tags."
        case .threshold: "Each event its predicate matches on its own, not the events the threshold tags."
        }
    }

    /// - Parameter target: The predicate in focus.
    /// - Returns: The Step popup for a sequence, then what the predicate finds.
    @ViewBuilder
    private func rows(_ target: IndicatorRuleDraft.PredicateTarget) -> some View {
        if draft.kind == .sequence {
            Picker("Step", selection: $draft.focusedStepID) {
                ForEach(Array(draft.steps.enumerated()), id: \.element.id) { index, step in
                    Text(step.name.isEmpty ? "Step \(index + 1)" : step.name).tag(Optional(step.id))
                }
            }
        }
        let predicate = draft[predicate: target]
        /// What it matches is what its uses of collections expand to.
        IndicatorPreview(predicate: (try? collections.expanded(predicate)) ?? predicate,
                         isUsable: isUsable(predicate), model: model)
    }

    /// - Parameter predicate: A predicate of the rule.
    /// - Returns: Can it be used as a rule on one event's? Another step's, or a threshold's count, may still be wrong.
    private func isUsable(_ predicate: String) -> Bool {
        var probe = indicator
        probe.rule = .event(predicate)
        return probe.problem(with: collections) == nil
    }
}


// MARK: - Preview
/// What an indicator's predicate finds among the events the main window shows, whatever its filters: how many, and the
/// first few, checked again a moment after the predicate stops changing.
struct IndicatorPreview: View {
    let predicate: String
    /// Can the predicate be used?
    let isUsable: Bool
    let model: EventQueryModel?

    @State private var preview: EventQueryModel.Preview?
    @State private var failure: String?

    var body: some View {
        Group {
            if model == nil {
                Text("Open Mac Monitor's main window to see what it finds.").foregroundStyle(.secondary)
            } else if !isUsable {
                Text("Fix the predicate to see what it finds.").foregroundStyle(.secondary)
            } else if let failure {
                Label(failure, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red)
            } else if let preview {
                LabeledContent("Matches") {
                    Text("\(preview.matched.formatted()) of \(preview.total.formatted()) events")
                        .monospacedDigit()
                }
                ForEach(preview.examples) { example in
                    HStack(spacing: 10) {
                        Text(example.time).monospacedDigit().foregroundStyle(.secondary)
                        Text(EventNames.chartLabel(example.type))
                            .fontWeight(.medium)
                        Text(example.context).lineLimit(1).truncationMode(.middle).foregroundStyle(.secondary)
                            .help(example.context)
                    }
                    .font(.caption.monospaced())
                }
                if preview.unchecked > 0 {
                    Text("\(preview.unchecked.formatted()) couldn't be checked.").font(.caption)
                        .foregroundStyle(.orange)
                }
            } else {
                HStack(spacing: 6) {
                    ProgressView().controlSize(.small)
                    Text("Checking every event…").foregroundStyle(.secondary)
                }
            }
        }
        .task(id: "\(isUsable)\(predicate)") {
            preview = nil
            failure = nil
            guard isUsable, let model else { return }
            /// Not on every keystroke.
            try? await Task.sleep(nanoseconds: 400_000_000)
            guard !Task.isCancelled else { return }
            do {
                preview = try await model.preview(predicate, for: .indicator)
            } catch is CancellationError {
            } catch {
                failure = (error as? CommandLineUsageError)?.message ?? error.localizedDescription
            }
        }
    }
}
