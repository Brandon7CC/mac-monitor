//
//  IndicatorChecklistView.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/16/26.
//

import SwiftUI
import AppKit
import SutroESFramework


// MARK: - Indicator checklist
/// What the Any indicator card needs to draw its checklist: which groups are open, the search, and what a click on a
/// checkbox does.
struct IndicatorChecklistControls {
    /// The open groups.
    let expansion: Binding<IndicatorChecklistExpansion>
    /// What was typed in the sheet's search, trimmed and lowercased, or "".
    let search: String
    /// Check or uncheck indicators, by identity.
    let check: ([UUID], Bool) -> Void
}


/// The indicators the Any indicator card filters by, in a group for each tactic: its chevron, a checkbox that's mixed
/// while only some of its indicators are checked, its name and how many are checked. A group opens to list each
/// indicator with a checkbox, its name and its technique. A footer checks or unchecks every indicator.
struct IndicatorChecklistView: View {
    let checklist: IndicatorChecklist
    let controls: IndicatorChecklistControls

    var body: some View {
        VStack(spacing: 0) {
            ForEach(checklist.groups) { group in
                Divider()
                let isOpen = controls.expansion.wrappedValue.isOpen(group, search: controls.search)
                groupRow(group, isOpen: isOpen)
                if isOpen {
                    ForEach(group.rows) { row in
                        indicatorRow(row)
                    }
                }
            }
            Divider()
            footer
        }
    }

    /// - Parameters:
    ///   - group: A tactic's indicators.
    ///   - isOpen: Is it open?
    /// - Returns: Its row: chevron, checkbox, name and count.
    private func groupRow(_ group: IndicatorChecklist.Group, isOpen: Bool) -> some View {
        let toggle = { controls.expansion.wrappedValue.toggle(group, search: controls.search) }
        return HStack(spacing: 8) {
            Button(action: toggle) {
                Image(systemName: "chevron.right").font(.caption.weight(.bold)).foregroundStyle(.secondary)
                    .rotationEffect(.degrees(isOpen ? 90 : 0))
                    .frame(width: 12)
            }
            .buttonStyle(.plain)
            .accessibilityLabel("\(group.title), \(isOpen ? "open" : "closed")")
            MixedCheckbox(state: group.state, label: group.title) {
                controls.check(group.ids, group.isCheckedByClick)
            }
            Button(action: toggle) {
                HStack {
                    Text(group.title).font(.callout).fontWeight(.semibold)
                    Spacer(minLength: 8)
                    Text(group.summary).font(.caption).foregroundStyle(.secondary).monospacedDigit()
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityHint("Opens or closes the tactic")
        }
        .padding(.vertical, 6)
    }

    /// - Parameter row: An indicator.
    /// - Returns: Its row: checkbox, name and technique.
    private func indicatorRow(_ row: IndicatorChecklist.Row) -> some View {
        HStack(spacing: 8) {
            MixedCheckbox(state: row.isChecked ? .on : .off, label: row.name) {
                controls.check([row.id], !row.isChecked)
            }
            Text(row.name).font(.callout).lineLimit(1).truncationMode(.tail)
            Spacer(minLength: 8)
            if let technique = row.technique {
                Text(technique).font(.caption.monospaced()).foregroundStyle(.secondary).lineLimit(1)
            }
        }
        .padding(.leading, 32)
        .padding(.vertical, 4)
        .help(row.technique.map { "\(row.name)\n\($0)" } ?? row.name)
    }

    /// Show all and Hide all.
    private var footer: some View {
        HStack(spacing: 8) {
            Spacer()
            Button("Show all") { controls.check(checklist.rows.map(\.id), true) }
                .disabled(checklist.checkedCount == checklist.totalCount)
            Button("Hide all") { controls.check(checklist.rows.map(\.id), false) }
                .disabled(checklist.checkedCount == 0)
        }
        .controlSize(.small)
        .padding(.vertical, 8)
    }
}


// MARK: - Checkbox
/// A checkbox that can be mixed, which SwiftUI's `Toggle` can't draw. Its state is the model's: a click only calls the
/// action, and the view is drawn again from what it changed.
private struct MixedCheckbox: NSViewRepresentable {
    let state: IndicatorChecklist.CheckState
    /// What VoiceOver says.
    let label: String
    let action: () -> Void

    /// - Parameter context: The representable's context, which has its coordinator.
    /// - Returns: The checkbox, set up to call the coordinator when clicked.
    func makeNSView(context: Context) -> NSButton {
        let button = NSButton(checkboxWithTitle: "", target: context.coordinator,
                              action: #selector(Coordinator.clicked))
        button.allowsMixedState = true
        button.controlSize = .small
        button.setContentHuggingPriority(.required, for: .horizontal)
        return button
    }

    /// Draws the checkbox as the model has it.
    ///
    /// - Parameters:
    ///   - button: The checkbox.
    ///   - context: The representable's context, which has its coordinator.
    func updateNSView(_ button: NSButton, context: Context) {
        context.coordinator.action = action
        button.setAccessibilityLabel(label)
        button.state = Self.controlState(state)
        context.coordinator.state = button.state
    }

    /// - Parameter state: A checkbox's state.
    /// - Returns: The AppKit state that draws it.
    private static func controlState(_ state: IndicatorChecklist.CheckState) -> NSControl.StateValue {
        switch state {
        case .on: return .on
        case .mixed: return .mixed
        case .off: return .off
        }
    }

    /// - Returns: The coordinator that calls the action when the checkbox is clicked.
    func makeCoordinator() -> Coordinator {
        Coordinator(action)
    }

    /// Calls the action when the checkbox is clicked, and keeps it drawn as the model has it until that changes.
    final class Coordinator: NSObject {
        var action: () -> Void
        var state = NSControl.StateValue.off

        /// - Parameter action: What to call when the checkbox is clicked.
        init(_ action: @escaping () -> Void) {
            self.action = action
        }

        /// Puts the checkbox back as the model has it, then calls the action.
        ///
        /// - Parameter sender: The checkbox that was clicked.
        @objc func clicked(_ sender: NSButton) {
            sender.state = state
            action()
        }
    }
}
