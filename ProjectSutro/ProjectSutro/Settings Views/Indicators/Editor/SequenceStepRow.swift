//
//  SequenceStepRow.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/10/26.
//

import SwiftUI
import SutroESFramework


// MARK: - Step row
/// One step in the Rule card's list of steps: its number badge, its name or Step and its place, its predicate on one
/// line cut in the middle, and how many events it matches on its own. A problem in it or its links marks it in red
/// instead, and the Security Extension's in red or orange, as the rule's line under the card. Clicking it selects it,
/// which opens it below the card and puts it in the Preview. Its context menu moves and deletes it.
struct SequenceStepRow: View {
    @Binding var draft: IndicatorRuleDraft
    /// The step's id in the draft.
    let id: UUID
    /// Its place in the sequence, from 1.
    let number: Int
    let context: RuleContext
    /// The main window's queries, or `nil` with no main window.
    let model: EventQueryModel?
    /// Deletes a step, or asks first.
    let delete: (UUID) -> Void

    var body: some View {
        let (title, isSelected) = (draft.title(of: id), draft.focusedStepID == id)
        let problems = draft.problems(of: id, collections: context.collections)
        let predicate = draft[step: id].predicate
        Button {
            draft.focusedStepID = id
        } label: {
            HStack(spacing: 8) {
                StepBadge(number: number)
                Text(title).fontWeight(isSelected ? .semibold : .regular).lineLimit(1).layoutPriority(1)
                Text(Self.oneLine(predicate) ?? "No predicate yet")
                    .font(.callout.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer(minLength: 4)
                if !problems.isEmpty {
                    ProblemMark(color: .red, help: "Something in it needs fixing.")
                } else if problems.sensor != nil {
                    ProblemMark(color: context.check.sensorColor, help: "The Security Extension can't run it.")
                } else {
                    StepMatchCount(predicate: (try? context.collections.expanded(predicate)) ?? predicate, model: model)
                }
            }
            .padding(.vertical, 3)
            .padding(.horizontal, 6)
            .background(isSelected ? Color.accentColor.opacity(0.15) : .clear, in: RoundedRectangle(cornerRadius: 6))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .contextMenu {
            StepActions(draft: $draft, id: id, canChange: context.canChange, delete: delete)
        }
        .accessibilityLabel(title == "Step \(number)" ? title : "Step \(number), \(title)")
        .accessibilityAddTraits(isSelected ? .isSelected : [])
    }

    /// - Parameter predicate: A step's predicate.
    /// - Returns: It on one line, each run of white space one space, or `nil` when it's empty.
    static func oneLine(_ predicate: String) -> String? {
        let words = predicate.split(whereSeparator: \.isWhitespace)
        return words.isEmpty ? nil : words.joined(separator: " ")
    }
}


/// A step row's mark for a problem, with help that says what it is.
private struct ProblemMark: View {
    let color: Color
    let help: String

    var body: some View {
        Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(color).help(help).accessibilityLabel(help)
    }
}


// MARK: - Match count
/// How many events a step's predicate matches on its own, among the events the main window shows, from the query the
/// Preview runs, checked again a moment after the predicate stops changing. Nothing shows while it's checked, or with
/// no main window. A row shows it only for a predicate that can be used.
struct StepMatchCount: View {
    let predicate: String
    let model: EventQueryModel?
    @State private var matched: Int?

    var body: some View {
        Text(matched.map { $0 == 1 ? "1 match" : "\($0.formatted()) matches" } ?? " ")
            .font(.callout)
            .monospacedDigit()
            .foregroundStyle(.secondary)
            .task(id: predicate) {
                matched = nil
                guard let model else { return }
                try? await Task.sleep(nanoseconds: IndicatorPreview.pause)
                guard !Task.isCancelled else { return }
                matched = try? await model.preview(predicate, for: .indicator, examples: 0).matched
            }
    }
}
