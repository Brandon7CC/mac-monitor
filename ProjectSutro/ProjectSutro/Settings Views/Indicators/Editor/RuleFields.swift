//
//  RuleFields.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/9/26.
//

import SwiftUI
import SutroESFramework


// MARK: - Number field
/// A whole number to type or step, kept within its limits: a threshold's Matches, and the number in Within.
struct NumberField: View {
    /// What it's for, for VoiceOver.
    let title: String
    @Binding var value: Int
    /// The numbers it may be.
    let range: ClosedRange<Int>

    var body: some View {
        let bounded = Binding { value } set: { value = min(max($0, range.lowerBound), range.upperBound) }
        HStack(spacing: 4) {
            TextField(title, value: bounded, format: .number)
                .labelsHidden()
                .multilineTextAlignment(.trailing)
                .monospacedDigit()
                .frame(width: 64)
            Stepper(title, value: bounded, in: range).labelsHidden()
        }
    }
}


// MARK: - Within
/// A rule's window in a row titled Within, as a number and a unit: seconds, minutes or hours. The number is kept
/// within what the unit allows of the rule's limits, and changing the unit keeps the number (``IndicatorWindow``).
/// Only the unit popup changes the unit, so a number typed or stepped stays in the unit shown.
struct WithinField: View {
    /// What its row is called, and its number for VoiceOver.
    var title = "Within"
    @Binding var window: IndicatorWindow
    /// The seconds the rule's window may be.
    let limits: ClosedRange<Int>
    /// A box before the number that turns the window on, or `nil` for a window that's always on. While it's off, the
    /// number and unit are dimmed.
    var isOn: Binding<Bool>?

    var body: some View {
        LabeledContent(title) {
            HStack(spacing: 6) {
                if let isOn {
                    Toggle(title, isOn: isOn).labelsHidden()
                }
                Group {
                    NumberField(title: title, value: $window.amount,
                                range: IndicatorWindow.amounts(of: window.unit, within: limits))
                    Picker("Unit", selection: $window.unit) {
                        ForEach(IndicatorWindow.Unit.allCases, id: \.self) { unit in
                            Text(unit.name(for: window.amount)).tag(unit)
                        }
                    }
                    .labelsHidden()
                    .fixedSize()
                }
                .disabled(isOn?.wrappedValue == false)
            }
        }
    }
}


// MARK: - Key paths
extension IndicatorRuleDraft.KeyList {
    /// What its row is called.
    var title: String {
        switch self {
        case .sequence: "Every step shares"
        case .threshold: "Counted by"
        }
    }

    /// What its row says while it names no key path.
    var emptyText: String {
        switch self {
        case .sequence: "Nothing"
        case .threshold: "Every match on this Mac"
        }
    }
}

/// A list of key paths: a sequence's Every step shares, or a threshold's Counted by. Its row has plus, which adds a
/// key path to type, and each key path has minus, which removes it, and a line under it when it's repeated or isn't
/// one the Security Extension can compare. Rows go by their ids in the draft, so the field being typed in keeps its
/// key path when a row above it is removed.
struct KeyPathList: View {
    @Binding var draft: IndicatorRuleDraft
    let list: IndicatorRuleDraft.KeyList

    var body: some View {
        let ids = draft.keyIDs(in: list)
        LabeledContent(list.title) {
            HStack(spacing: 8) {
                if ids.isEmpty { Text(list.emptyText).foregroundStyle(.secondary) }
                RowButton(symbol: "plus", help: "Add a key path") { draft.addKey(to: list) }
                    .disabled(!draft.canAddKey(to: list))
            }
        }
        ForEach(ids, id: \.self) { id in
            HStack(spacing: 8) {
                TextField("Key path", text: $draft[dynamicMember: \.[key: id, in: list]],
                          prompt: Text("process.audit_token.pid"))
                    .labelsHidden()
                    .font(.callout.monospaced())
                RowButton(symbol: "minus", help: "Remove the key path") { draft.removeKey(id, from: list) }
            }
            if let problem = draft.keyProblem(of: id, in: list) {
                ProblemLine(text: problem)
            }
        }
    }
}


// MARK: - Small parts
/// A borderless button with a symbol, as a list's plus and minus and a step's header have.
struct RowButton: View {
    let symbol: String
    /// What it does, for its help and VoiceOver.
    let help: String
    let action: () -> Void

    var body: some View {
        Button(action: action) { Image(systemName: symbol) }
            .buttonStyle(.borderless)
            .help(help)
            .accessibilityLabel(help)
    }
}

/// A line under a field saying what's wrong with it, red unless given another color.
struct ProblemLine: View {
    let text: String
    var color = Color.red

    var body: some View {
        Label(text, systemImage: "exclamationmark.triangle.fill").font(.caption)
            .foregroundStyle(color).textSelection(.enabled)
    }
}
