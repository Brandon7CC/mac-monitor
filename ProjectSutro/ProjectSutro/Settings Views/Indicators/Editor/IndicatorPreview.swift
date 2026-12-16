//
//  IndicatorPreview.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/9/26.
//

import SwiftUI
import CoreData
import SutroESFramework


// MARK: - Rule preview
/// The last rows of the indicator editor's Rule card: what the predicate in focus finds among the events the main
/// window shows. That's a rule on one event's, a threshold's, or the sequence's step selected in the card's list. A
/// threshold's and a step's say they're the events each matches on its own, not the events the rule tags. A predicate
/// the Security Extension can't run counts nothing, and the preview says so.
struct RulePreview: View {
    let draft: IndicatorRuleDraft
    /// The indicator as it's edited, which checks the predicate in focus.
    let indicator: Indicator
    /// The Mac's collections, which the predicate's uses are expanded with.
    let collections: IndicatorCollections
    /// The main window's queries, or `nil` with no main window.
    let model: EventQueryModel?
    /// The event Start from an Event picked, or `nil` for none.
    let source: NSManagedObjectID?
    /// The indicators to say already mark what it finds, or `nil` to say nothing. Only a rule on one event says it,
    /// as a step or a threshold isn't the rule another indicator has.
    let overlap: PreviewOverlap?

    var body: some View {
        if let target = draft.focus {
            let predicate = draft[predicate: target]
            let check = check(predicate)
            /// What it matches is what its uses of collections expand to.
            IndicatorPreview(predicate: (try? collections.expanded(predicate)) ?? predicate,
                             isUsable: check.isUsable, runs: check.runs, model: model, source: source,
                             overlap: draft.kind == .event ? overlap : nil)
            if let note {
                Text(note).font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    /// What the preview says under its rows, for a kind whose rule tags other than each match.
    private var note: String? {
        switch draft.kind {
        case .event: nil
        case .sequence:
            "\(draft.focusedStepID.map { draft.title(of: $0) } ?? "The step") matches on its own, not what the "
                + "sequence tags."
        case .threshold: "Each event on its own, not what the threshold tags."
        }
    }

    /// Checks a predicate as a rule on one event's. The Security Extension's check refuses whatever Mac Monitor's
    /// does, so Mac Monitor's runs only when the Security Extension's refuses it.
    ///
    /// - Parameter predicate: A predicate of the rule.
    /// - Returns: Can it be used, and can the Security Extension run it? Another step's, or a threshold's count, may
    ///   still be wrong.
    private func check(_ predicate: String) -> (isUsable: Bool, runs: Bool) {
        var probe = indicator
        probe.rule = .event(predicate)
        guard probe.sensorProblem(with: collections) != nil else { return (true, true) }
        return (probe.problem(with: collections) == nil, false)
    }
}

/// The indicators a preview counts on what it finds, to say when one already marks them.
struct PreviewOverlap {
    /// The Mac's indicators and collections.
    let set: IndicatorSet
    /// The edited indicator's identity, which never counts, or `nil` for a new one.
    let excluding: UUID?
    /// Does Mac Monitor ship an indicator, by its identity?
    let isShipped: (UUID) -> Bool
    /// Runs when Show in Settings is pressed, such as closing the sheet the preview is on. Nothing unless given.
    var showingInSettings: () -> Void = {}
}


// MARK: - Preview
/// What an indicator's predicate finds among the events the main window shows, whatever their filters: how many, with
/// the first few under Show Examples, checked again a moment after the predicate stops changing. Then whether it
/// includes the event it was started from, and an existing indicator that already marks most of what it finds.
struct IndicatorPreview: View {
    let predicate: String
    /// Can the predicate be used?
    let isUsable: Bool
    /// Can the Security Extension run it? When it can't, the preview says so in place of a count.
    var runs = true
    let model: EventQueryModel?
    /// The event Start from an Event picked, or `nil` for none.
    let source: NSManagedObjectID?
    let overlap: PreviewOverlap?

    @State private var preview: EventQueryModel.Preview?
    /// How long a predicate stays unchanged before it's checked, in nanoseconds, so not on every keystroke.
    static let pause: UInt64 = 400_000_000
    @State private var failure: String?
    @AppStorage("indicatorEditor.showsExamples") private var showsExamples = true

    var body: some View {
        Group {
            if model == nil {
                status("Open Mac Monitor's main window to see what it finds.")
            } else if predicate.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                status("Add a condition to see what it finds among the events the main window has.")
            } else if !isUsable {
                status("Fix the rule to see what it finds.")
            } else if !runs {
                status("The Security Extension can't run this rule.")
            } else if let failure {
                Label(failure, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red)
            } else if let preview {
                found(preview)
            } else {
                HStack(spacing: 6) {
                    ProgressView().controlSize(.small)
                    Text("Checking every event…").foregroundStyle(.secondary)
                }
            }
        }
        .task(id: "\(isUsable)\(runs)\(predicate)\(String(describing: source))"
                + "\(String(describing: overlap?.excluding))") {
            preview = nil
            failure = nil
            guard isUsable, runs, let model, !predicate.isEmpty else { return }
            try? await Task.sleep(nanoseconds: Self.pause)
            guard !Task.isCancelled else { return }
            do {
                preview = try await model.preview(predicate, for: .indicator, including: source,
                                                  overlap: overlap.map { ($0.set, $0.excluding) })
            } catch is CancellationError {
            } catch {
                failure = (error as? CommandLineUsageError)?.message ?? error.localizedDescription
            }
        }
    }

    /// - Parameter preview: What the predicate found.
    /// - Returns: Its rows: the count with Show Examples, the examples, whether it includes the event it was started
    ///   from, and the indicator that already marks what it finds.
    @ViewBuilder
    private func found(_ preview: EventQueryModel.Preview) -> some View {
        HStack(spacing: 8) {
            Circle().fill(preview.matched > 0 ? Color.green : Color.secondary).frame(width: 8, height: 8)
            Text("**\(preview.matched.formatted())** of \(preview.total.formatted()) events match").monospacedDigit()
            Spacer()
            if !preview.examples.isEmpty {
                Button(showsExamples ? "Hide Examples" : "Show Examples") { showsExamples.toggle() }
                    .buttonStyle(.link)
            }
        }
        if showsExamples {
            ForEach(preview.examples) { example in
                HStack(spacing: 10) {
                    Text(example.time).monospacedDigit().foregroundStyle(.secondary)
                    Text(example.process).fontWeight(.medium).lineLimit(1).frame(width: 110, alignment: .leading)
                    Text(example.context).lineLimit(1).truncationMode(.middle).foregroundStyle(.secondary)
                }
                .font(.caption.monospaced())
                .textSelection(.enabled)
                .help("\(EventNames.chartLabel(example.type)): \(example.context)")
            }
        }
        if preview.unchecked > 0 {
            Text("\(preview.unchecked.formatted()) couldn't be checked.").font(.caption).foregroundStyle(.orange)
        }
        if let includes = preview.includesSource {
            Label(includes ? "Includes this event" : "Doesn't include this event",
                  systemImage: includes ? "checkmark.circle.fill" : "exclamationmark.circle.fill")
                .foregroundStyle(includes ? Color.green : Color.orange)
        }
        if let overlap, let hint = preview.overlap?.hint(matched: preview.matched, isShipped: overlap.isShipped) {
            HStack(spacing: 6) {
                Label(hint.text, systemImage: "info.circle").foregroundStyle(.secondary)
                ShowInSettingsButton(indicator: hint.indicator, then: overlap.showingInSettings)
            }
        }
    }

    /// - Parameter text: Why there's nothing to count yet.
    /// - Returns: The line, after a gray dot.
    private func status(_ text: String) -> some View {
        HStack(spacing: 8) {
            Circle().fill(Color.secondary).frame(width: 8, height: 8)
            Text(text).foregroundStyle(.secondary)
        }
    }
}
