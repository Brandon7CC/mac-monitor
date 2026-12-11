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

    var body: some View {
        LabeledContent(title) {
            HStack(spacing: 6) {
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
        }
    }
}


// MARK: - Scope
/// A sequence's All steps in, or a threshold's Count per: a popup of named choices, One process, One session, Any
/// process or Whole Mac, and Custom (``IndicatorRuleDraft/SameScope``). Custom shows the key paths, a row each with
/// the key list and minus, then Add Key Path. A row's problem shows under it once it has a key path, or once typing in
/// it has ended. Rows go by their ids in the draft, so the field being typed in keeps its key path when a row above it
/// is removed.
struct ScopePicker: View {
    @Binding var draft: IndicatorRuleDraft
    let list: IndicatorRuleDraft.KeyList
    /// The event whose key paths a row's list offers first, or `nil`.
    let event: String?
    /// The row just added, which takes the keyboard as it appears.
    @State private var added: UUID?
    /// The rows whose typing has ended, which may show an empty row's problem.
    @State private var ended: Set<UUID> = []

    var body: some View {
        Picker(list.title, selection: $draft[dynamicMember: \.[scope: list]]) {
            ForEach(IndicatorRuleDraft.SameScope.allCases, id: \.self) { scope in
                Text(scope.title(in: list)).tag(scope).disabled(!draft.allows(scope, in: list))
            }
        }
        if draft[scope: list] == .custom {
            ForEach(draft.keyIDs(in: list), id: \.self) { id in
                HStack(spacing: 8) {
                    KeyPathTextField(text: $draft[dynamicMember: \.[key: id, in: list]], event: event,
                                     focuses: id == added) { ended.insert(id) }
                    RowButton(symbol: "minus", help: "Remove the key path") { draft.removeKey(id, from: list) }
                }
                if let problem = draft.keyProblem(of: id, in: list),
                   !draft[key: id, in: list].isEmpty || ended.contains(id) {
                    ProblemLine(text: problem)
                }
            }
            Button {
                if draft.addKey(to: list) { added = draft.keyIDs(in: list).last }
            } label: {
                Label("Add Key Path", systemImage: "plus")
            }
            .buttonStyle(.borderless)
            .disabled(!draft.canAddKey(to: list))
            .help(draft.canAddKey(to: list) ? "Add a key path the events share"
                  : "It lists at most \(list.limit) key paths.")
        }
    }
}


// MARK: - Small parts
/// A row's borderless button with a plus that adds something, such as a step. It keeps its whole title, which a
/// grouped form on macOS 13 would cut short, and its row's leading edge.
struct AddButton: View {
    let title: String
    let action: () -> Void

    var body: some View {
        HStack {
            Button(action: action) {
                Label { Text(title).fixedSize() } icon: { Image(systemName: "plus") }
            }
            .buttonStyle(.borderless)
            Spacer(minLength: 0)
        }
    }
}

/// A borderless button with a symbol, as a list's minus has.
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

/// A step's number in a filled circle, in the accent color, as its row and its section's header show it.
struct StepBadge: View {
    /// Its place in the sequence, from 1.
    let number: Int

    var body: some View {
        Image(systemName: "\(number).circle.fill")
            .foregroundStyle(.tint)
            .accessibilityHidden(true)
    }
}
