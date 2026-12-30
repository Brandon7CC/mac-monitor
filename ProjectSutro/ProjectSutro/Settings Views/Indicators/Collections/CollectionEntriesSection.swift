//
//  CollectionEntriesSection.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/9/26.
//

import SwiftUI
import SutroESFramework


// MARK: - Entries
/// A collection's entries: each a row with how it matches, its value and minus, and a line under it when it can't be
/// used, then Add Entry. Rows go by their ids in the draft, so the field being typed in keeps its value when a row
/// above it is removed.
struct CollectionEntriesSection: View {
    @Binding var draft: IndicatorCollectionDraft
    let check: IndicatorCollectionCheck

    var body: some View {
        Section("Entries") {
            ForEach(draft.rows) { row in
                let entry = $draft[dynamicMember: \.[entry: row.id]]
                HStack(spacing: 8) {
                    EntryKindPicker(kind: entry.kind)
                    TextField("Value", text: entry.value, prompt: Text("Value"))
                        .labelsHidden()
                        .font(.callout.monospaced())
                    RowButton(symbol: "minus", help: "Remove the entry") { draft.removeEntry(row.id) }
                }
                if let problem = check.entryProblems[row.id] {
                    ProblemLine(text: problem)
                }
            }
            if let problem = check.countProblem {
                ProblemLine(text: problem)
            }
            Button { draft.addEntry() } label: {
                Label("Add Entry", systemImage: "plus")
            }
            .buttonStyle(.borderless)
            .disabled(!draft.canAddEntry)
        }
    }
}


/// The popup of how an entry matches. Each kind's help says what it matches, with an example.
private struct EntryKindPicker: View {
    @Binding var kind: IndicatorCollection.Entry.Kind

    var body: some View {
        Picker("Matches", selection: $kind) {
            ForEach(IndicatorCollection.Entry.Kind.allCases, id: \.self) { kind in
                Text(kind.title).tag(kind).help(kind.help)
            }
        }
        .labelsHidden()
        .frame(width: 200, alignment: .leading)
        .help(kind.help)
    }
}


// MARK: - Used by
/// The indicators that use a collection, each with the size its predicate expands to against a predicate's limit,
/// and a line under it when the collection as it's edited would stop it from running. A line under them says why the
/// collection can't be deleted while they use it.
struct CollectionUsersSection: View {
    let check: IndicatorCollectionCheck

    var body: some View {
        Section {
            if check.users.isEmpty {
                Text("No indicator uses it.").foregroundStyle(.secondary)
            }
            ForEach(check.users) { user in
                LabeledContent(user.indicator.name) {
                    if let size = user.size {
                        Text(size).monospacedDigit().foregroundStyle(.secondary)
                    }
                }
                if let problem = user.problem {
                    ProblemLine(text: problem)
                }
            }
            if let note = check.deleteNote {
                Text(note).font(.caption).foregroundStyle(.secondary)
            }
        } header: {
            Text("Used by")
        } footer: {
            if !check.users.isEmpty {
                Text("Each size is the indicator's longest predicate that uses it, with its entries written out.")
                    .foregroundStyle(.secondary)
            }
        }
    }
}
