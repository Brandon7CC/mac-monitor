//
//  IndicatorEditor.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 11/8/26.
//

import SwiftUI
import SutroESFramework


// MARK: - Editing
/// An indicator to add or change: its name, what it means, its symbol and color, how it marks the tables, its severity,
/// its ATT&CK tactic and technique, and its rule. The rule is a predicate on one event, a sequence or a threshold,
/// picked with the Kind control (``IndicatorRuleSection``), with what its predicate in focus finds among the events
/// the main window shows, and why the Security Extension can't run it, as it's typed. All but how it marks the tables
/// is the Mac's, and can't be changed while the Mac's indicators can't. It fills its own window
/// (``IndicatorEditorWindow``), titled with the indicator's name, which asks before closing with changes unsaved.
struct IndicatorEditor: View {
    @State private var indicator: Indicator
    /// The indicator as the editor opened it, which says whether anything is unsaved.
    private let opened: Indicator
    /// The editor's window, once it's in one, which Save and Delete close, and Cancel asks to close.
    @State private var window: NSWindow?
    /// Is the question about unsaved changes showing?
    @State private var confirmsClose = false
    /// The rule part, a rule of each kind, which writes the indicator's rule on every change (``rule``).
    @State private var draft: IndicatorRuleDraft
    /// The predicate Choose Representative Event writes, while its events are showing.
    @State private var choosing: IndicatorRuleDraft.PredicateTarget?
    /// Did Choose Representative Event find no events?
    @State private var hasNoEvents = false
    /// Is the delete confirmation showing?
    @State private var confirmsDelete = false
    /// Are the About facts unfolded? Folded when the editor opens.
    @State private var showsAbout = false
    /// The main window's queries, for the preview, or `nil` with no main window.
    let model: EventQueryModel?
    /// The Mac's collections, which the predicate's uses are expanded with to check and preview it.
    let collections: IndicatorCollections
    /// May the Mac's indicators be changed? How it marks the tables always may.
    let canChange: Bool
    /// Does the Security Extension run a kind of rule? The Kind control refuses one it can't.
    let runs: (Indicator.Rule.Kind) -> Bool
    let save: (Indicator) -> Void
    /// Removes the indicator. `nil` for one that isn't saved yet.
    let delete: ((Indicator) -> Void)?
    /// Where the indicator comes from and what it runs on, or `nil` for one that isn't saved yet.
    let about: IndicatorAbout?

    /// - Parameters:
    ///   - indicator: The indicator to start from.
    ///   - model: The main window's queries.
    ///   - collections: The Mac's collections.
    ///   - canChange: May the Mac's indicators be changed?
    ///   - runs: Does the Security Extension run a kind of rule (``IndicatorEngine/runs(_:)``)?
    ///   - save: Keeps the indicator.
    ///   - delete: Removes it, or `nil` when it's new or can't be.
    ///   - about: Where it comes from and what it runs on, or `nil` when it's new.
    init(indicator: Indicator, model: EventQueryModel?, collections: IndicatorCollections, canChange: Bool = true,
         runs: @escaping (Indicator.Rule.Kind) -> Bool, save: @escaping (Indicator) -> Void,
         delete: ((Indicator) -> Void)? = nil, about: IndicatorAbout? = nil) {
        _indicator = State(initialValue: indicator)
        _draft = State(initialValue: IndicatorRuleDraft(indicator.rule))
        opened = indicator
        self.model = model
        self.collections = collections
        self.canChange = canChange
        self.runs = runs
        self.save = save
        self.delete = delete
        self.about = about
    }

    var body: some View {
        let check = RuleCheck(indicator, collections: collections, opened: opened.rule)
        let context = RuleContext(check: check, collections: collections, canChange: canChange,
                                  chooseEvent: chooseEvent)
        let blocker = saveBlocker(check)
        BottomBarStack {
            Form {
                if !canChange {
                    Text("This Mac's indicators can't be changed now, so only how the event tables mark this one "
                         + "can.")
                        .foregroundStyle(.secondary)
                }
                if let about {
                    Section {
                        DisclosureGroup(isExpanded: $showsAbout) {
                            ForEach(about.rows) { row in
                                LabeledContent(row.name) {
                                    Text(row.value)
                                        .font(row.name == "ID" ? .body.monospaced() : .body)
                                        .foregroundStyle(.secondary)
                                        .textSelection(.enabled)
                                }
                            }
                        } label: {
                            LabeledContent("About") {
                                if !showsAbout { Text(about.summary).foregroundStyle(.secondary) }
                            }
                        }
                    }
                }
                Section {
                    TextField("Name", text: $indicator.name, prompt: Text("Reflective loading"))
                    TextField("Description", text: $indicator.description,
                              prompt: Text("Why it's worth a look"), axis: .vertical)
                        .lineLimit(2...4)
                    LabeledContent("Symbol") { SymbolPicker(indicator: $indicator) }
                    colorPicker("Color", selection: $indicator.color)
                    Picker("Severity", selection: $indicator.severity) {
                        ForEach(IndicatorSeverity.allCases.reversed(), id: \.self) { Text($0.name).tag($0) }
                    }
                    .pickerStyle(.segmented)
                    .help("How closely a match is worth looking at. Every record that lists it says so.")
                }
                .disabled(!canChange)
                Section {
                    LabeledContent("Event tables") {
                        HStack(spacing: 14) {
                            ForEach(Indicator.TableMarks.each.indices, id: \.self) { position in
                                tableMarkToggle(Indicator.TableMarks.each[position])
                            }
                        }
                        .toggleStyle(.checkbox)
                    }
                    .help("How the Unified and Process Execution tables mark its events: the row's dot, its symbol "
                          + "before the event, and the event's type, or an exec's process name, in its color. None "
                          + "leaves its events unmarked, and out of Any indicator, under the Filters button.")
                } footer: {
                    Text("Yours: each user of this Mac chooses how the tables mark it.").foregroundStyle(.secondary)
                }
                Section("MITRE ATT&CK") {
                    TacticPicker(tactic: $indicator.tactic)
                    TextField("Technique", text: Binding { indicator.technique ?? "" } set: { text in
                        let trimmed = text.trimmingCharacters(in: .whitespaces)
                        indicator.technique = trimmed.isEmpty ? nil : trimmed
                    }, prompt: Text("T1543.001"))
                }
                .disabled(!canChange)
                IndicatorRuleSection(draft: rule, context: context, runs: runs, model: model)
                RulePreviewSection(draft: rule, indicator: indicator, collections: collections, model: model)
            }
            .formStyle(.grouped)
        } bar: {
            actionBar(blocker)
        }
        .confirmationDialog(deleteQuestion.title, isPresented: $confirmsDelete) {
            Button("Delete", role: .destructive) {
                delete?(opened)
                window?.close()
            }
        } message: {
            Text(deleteQuestion.message)
        }
        /// No wider than the form needs, so Zoom makes it taller, not wider.
        .frame(minWidth: 560, idealWidth: 760, maxWidth: 900, minHeight: 520, idealHeight: 860)
        .navigationTitle(indicator.name.trimmingCharacters(in: .whitespaces).isEmpty ? "New Indicator" : indicator.name)
        .background(WindowCloseGuard(isEdited: indicator != opened, found: { window = $0 }) { _ in
            guard indicator != opened else { return true }
            confirmsClose = true
            return false
        })
        .confirmationDialog(closeQuestion, isPresented: $confirmsClose) {
            if blocker == nil { Button("Save") { saveAndClose() } }
            Button("Don't Save", role: .destructive) { window?.close() }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(blocker == nil ? "Your changes are lost if you don't save them."
                 : "It can't be saved as it is, so your changes are lost if you close it.")
        }
        .sheet(isPresented: Binding { choosing != nil } set: { if !$0 { choosing = nil } }) {
            if let target = choosing {
                let written = !draft[predicate: target].trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                RepresentativeEventSheet(replacesPredicate: written) { rule.wrappedValue[predicate: target] = $0 }
            }
        }
        .alert("No events are recorded", isPresented: $hasNoEvents) {
            Button("OK") {}
        } message: {
            Text("Record some events or open a trace, then choose one to start the predicate from.")
        }
    }

    /// What Delete asks first, about the indicator as it was saved.
    private var deleteQuestion: (title: String, message: String) {
        IndicatorsPage.deleteQuestion(for: opened, isShipped: about?.isShipped == true)
    }

    /// What closing with changes unsaved asks.
    private var closeQuestion: String {
        let name = indicator.name.trimmingCharacters(in: .whitespaces)
        return name.isEmpty ? "Save the new indicator?" : "Save the changes to \(name)?"
    }

    /// - Parameter check: The rule's check, as it is now.
    /// - Returns: Why Save can't keep the indicator, or `nil` when it can. It needs a name, a rule with no problem,
    ///   and a rule the Security Extension can run.
    private func saveBlocker(_ check: RuleCheck) -> String? {
        indicator.saveBlocker(problem: check.problem, sensorBlocks: check.blocks)
    }

    /// - Parameter blocker: Why Save is off, or `nil` when it's on.
    /// - Returns: The bar below the form: Delete Indicator at the left, why Save is off, then Cancel and Save. Cancel
    ///   and Escape ask before losing changes, as the close button does.
    private func actionBar(_ blocker: String?) -> some View {
        HStack {
            if delete != nil {
                Button("Delete Indicator…", role: .destructive) { confirmsDelete = true }
                    .destructiveLabel()
            }
            if let blocker {
                Text(blocker).foregroundStyle(.secondary).lineLimit(2).help(blocker)
            }
            Spacer()
            Button("Cancel", role: .cancel) { window?.performClose(nil) }.keyboardShortcut(.cancelAction)
            Button("Save") { saveAndClose() }
                .keyboardShortcut(.defaultAction)
                .disabled(blocker != nil)
                .help(blocker ?? "")
        }
    }

    /// Keep the indicator, and close the window.
    private func saveAndClose() {
        save(indicator)
        window?.close()
    }

    /// The rule part, as its views edit it. Every change writes the indicator's rule, which stays the rule it opened
    /// with until something is edited, a kind only looked at included.
    private var rule: Binding<IndicatorRuleDraft> {
        Binding { draft } set: { changed in
            draft = changed
            indicator.rule = changed.rule
        }
    }

    /// Show the newest events, to start one of the rule's predicates from one, or say there are none.
    ///
    /// - Parameter target: The predicate the chosen event writes.
    private func chooseEvent(for target: IndicatorRuleDraft.PredicateTarget) {
        if RepresentativeEvent.anyRecorded { choosing = target } else { hasNoEvents = true }
    }

    /// - Parameter each: A table mark, its name and its title (``Indicator/TableMarks/each``).
    /// - Returns: Its checkbox, which marks the tables with it, or not, leaving the others as they are.
    private func tableMarkToggle(_ each: (mark: Indicator.TableMarks, name: String, title: String)) -> some View {
        Toggle(each.title, isOn: Binding {
            indicator.tableMarks.contains(each.mark)
        } set: { isOn in
            if isOn { indicator.tableMarks.insert(each.mark) } else { indicator.tableMarks.remove(each.mark) }
        })
    }

    /// - Parameters:
    ///   - title: What the menu is called.
    ///   - selection: The color it sets.
    /// - Returns: A menu of the colors.
    private func colorPicker(_ title: String, selection: Binding<Indicator.Color>) -> some View {
        Picker(title, selection: selection) {
            ForEach(Indicator.Color.allCases, id: \.self) { color in
                Text(color.rawValue.capitalized).tag(color)
            }
        }
    }
}

