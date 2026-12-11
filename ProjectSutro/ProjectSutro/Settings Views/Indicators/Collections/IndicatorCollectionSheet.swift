//
//  IndicatorCollectionSheet.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/9/26.
//

import SwiftUI
import SutroESFramework


// MARK: - Collection sheet
/// A collection to add or change, laid out as the indicator editor is: its name, what it holds, its description and
/// whether it ignores case, its entries (``CollectionEntriesSection``), and the indicators that use it with the size
/// each expands to (``CollectionUsersSection``). The lines under each field say what's wrong, as the Security
/// Extension would. Save is off while anything is, or nothing changed, or the Mac's collection changed since the sheet
/// opened, and waits for the Security Extension's answer, with Cancel off: a refusal shows here and the sheet stays
/// open. While indicators use the collection its name can't change and it can't be deleted.
struct IndicatorCollectionSheet: View {
    @Environment(\.dismiss) private var dismiss
    @ObservedObject var store: IndicatorStore
    @State private var draft: IndicatorCollectionDraft
    /// Is the delete confirmation showing?
    @State private var confirmsDelete = false
    /// Is a change on its way to the Security Extension?
    @State private var isSending = false
    /// What the Security Extension refused, and why, while its alert shows.
    @State private var refusal: (title: String, message: String)?
    /// Is the sheet still showing? A reply that comes after it closed is left to Settings' alert.
    @State private var presence = Presence()
    /// Why the Mac's collections can't be changed now, or `nil` when they can.
    let lock: String?

    /// - Parameters:
    ///   - collection: The collection to change, or `nil` to add one.
    ///   - store: The Mac's indicators and collections.
    ///   - lock: Why the Mac's collections can't be changed now, or `nil` when they can.
    init(collection: IndicatorCollection?, store: IndicatorStore, lock: String?) {
        _draft = State(initialValue: IndicatorCollectionDraft(collection))
        self.store = store
        self.lock = lock
    }

    var body: some View {
        let check = IndicatorCollectionCheck(draft, in: store.set, unreadable: store.unreadableCollections)
        let canChange = lock == nil
        VStack(spacing: 0) {
            Form {
                if let lock {
                    Text(lock).foregroundStyle(.secondary)
                }
                if let problem = check.setProblem ?? check.staleProblem {
                    ProblemLine(text: problem)
                }
                Section {
                    TextField("Name", text: $draft.name, prompt: Text("launch_folders"))
                        .disabled(check.isNameLocked)
                    if let problem = check.nameProblem {
                        ProblemLine(text: problem)
                    }
                    if let note = check.nameNote {
                        Text(note).font(.caption).foregroundStyle(.secondary)
                    }
                    Picker("Holds", selection: $draft.holds) {
                        ForEach(IndicatorCollection.Holds.allCases, id: \.self) { Text($0.title).tag($0) }
                    }
                    TextField("Description", text: $draft.description, prompt: Text("What it holds and why"),
                              axis: .vertical)
                        .lineLimit(2...4)
                    if let problem = check.descriptionProblem {
                        ProblemLine(text: problem)
                    }
                    Toggle("Ignore case", isOn: $draft.caseInsensitive)
                        .help("Every entry matches whatever its case, as [c] does.")
                } footer: {
                    Text("Indicators use it as key_path IN $\(draft.name.isEmpty ? "name" : draft.name).")
                        .foregroundStyle(.secondary)
                }
                .disabled(!canChange)
                CollectionEntriesSection(draft: $draft, check: check)
                    .disabled(!canChange)
                CollectionUsersSection(check: check)
            }
            .formStyle(.grouped)
            Divider()
            HStack {
                if !draft.isNew, canChange {
                    Button("Delete Collection…", role: .destructive) { confirmsDelete = true }
                        .destructiveLabel()
                        .disabled(!check.canDelete || isSending)
                }
                Spacer()
                if isSending {
                    ProgressView().controlSize(.small)
                }
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                    .disabled(isSending)
                Button("Save", action: save)
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canChange || !check.canSave || isSending)
            }
            .padding(.horizontal, 20).padding(.vertical, 12)
        }
        .confirmationDialog("Delete \(draft.original?.name ?? draft.name)?", isPresented: $confirmsDelete) {
            Button("Delete", role: .destructive, action: delete)
        } message: {
            Text("It's removed for every user of this Mac.")
        }
        .alert(refusal?.title ?? "", isPresented: Binding { refusal != nil } set: { if !$0 { refusal = nil } }) {
            Button("OK") {}
        } message: {
            Text(refusal?.message ?? "")
        }
        .interactiveDismissDisabled(isSending)
        .onDisappear { presence.isShowing = false }
        /// It opens about as tall as a new collection's sections and keeps that height while entries are added,
        /// rather than following its content. It scrolls past that, and may be widened for long paths.
        .frame(minWidth: 520, idealWidth: 560, maxWidth: 760, minHeight: 320, idealHeight: 440, maxHeight: 860)
    }

    /// Send the collection as it's edited to the Security Extension, in place of the one the sheet opened.
    private func save() {
        isSending = true
        let presence = presence
        store.saveCollection(draft.collection, from: draft.original) { reply in
            finish(reply, refused: "The Security Extension didn't save the collection", showing: presence)
        }
    }

    /// Ask the Security Extension to remove the collection the sheet opened.
    private func delete() {
        guard let original = draft.original else { return }
        isSending = true
        let presence = presence
        store.deleteCollection(original) { reply in
            finish(reply, refused: "The Security Extension didn't delete the collection", showing: presence)
        }
    }

    /// Close the sheet once the Security Extension took the change, or say why it didn't. A refusal is shown here
    /// alone: the engine's ``IndicatorEngine/failure`` for it is cleared, so Settings doesn't show it again. Once
    /// the sheet has closed some other way, nothing is done here, and Settings' alert shows a refusal.
    ///
    /// - Parameters:
    ///   - reply: The Security Extension's answer, or `nil` when there was none or nothing was sent.
    ///   - title: What the alert says was refused.
    ///   - presence: Whether the sheet that sent the change is still showing.
    private func finish(_ reply: IndicatorReply?, refused title: String, showing presence: Presence) {
        guard presence.isShowing else { return }
        isSending = false
        guard reply?.status == .ok else {
            let engine = store.engine
            refusal = (title, reply?.failure ?? engine.failure ?? IndicatorEngine.updateNotice)
            engine.failure = nil
            return
        }
        dismiss()
    }
}


/// Whether a collection's sheet is still showing, which a reply that comes later reads.
private final class Presence {
    var isShowing = true
}
