//
//  IndicatorEditor.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 11/8/26.
//

import SwiftUI
import CoreData
import SutroESFramework


// MARK: - Editing
/// An indicator to add or change. A header holds its symbol and color, its name and what it means
/// (``IndicatorHeader``). Then Details: its severity, its ATT&CK tactic and technique, and how it marks the tables
/// (``IndicatorDetails``). Then the Rule card: the rule is a predicate on one event, a sequence or a threshold, picked
/// with the Kind control (``IndicatorRuleSection``), with what its predicate in focus finds among the events the main
/// window shows, and why the Security Extension can't run it, as it's typed. A saved indicator ends with About
/// (``IndicatorAboutSection``). All but how it marks the tables is the Mac's, and can't be changed while the Mac's
/// indicators can't. It fills its own window (``IndicatorEditorWindow``),
/// titled with the indicator's name, which asks before closing with changes unsaved.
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
    /// Start from an Event, while it's showing.
    @State private var factSheet: FactSheet?
    /// The event Start from an Event picked last, and the predicate it wrote. The preview says whether it includes
    /// the event only while that predicate is in focus.
    @State private var source: (target: IndicatorRuleDraft.PredicateTarget, id: NSManagedObjectID)?
    /// The header's note about where the look came from, and the look it's about. It shows while the look is unchanged.
    @State private var lookNote: (text: String, look: String)?
    /// The events the editor opened Start from an Event with, by their ids.
    private let startEvents: [UUID]
    /// Called once Start from an Event has opened with them.
    private let openedEvents: () -> Void
    /// The event the indicator was already started from, by its id, such as one the New Indicator sheet picked.
    private let sourceEvent: UUID?
    /// Has Start from an Event opened with them?
    @State private var startedFromEvents = false
    /// Did Start from an Event find no events?
    @State private var hasNoEvents = false
    /// Is the delete confirmation showing?
    @State private var confirmsDelete = false
    /// The main window's queries, for the preview, or `nil` with no main window.
    let model: EventQueryModel?
    /// The Mac's collections, which the predicate's uses are expanded with to check and preview it.
    let collections: IndicatorCollections
    /// May the Mac's indicators be changed? How it marks the tables always may.
    let canChange: Bool
    /// Does the Security Extension run a kind of rule? The Kind control refuses one it can't.
    let runs: (Indicator.Rule.Kind) -> Bool
    /// Does Mac Monitor ship an indicator, by its identity?
    let isShipped: (UUID) -> Bool
    /// The Mac's indicators, which the preview says already mark what it finds, or `nil` to say nothing.
    let set: IndicatorSet?
    /// Keeps the indicator, then calls back with `nil` once the Mac's set has it, or with why it doesn't.
    let save: (Indicator, @escaping (String?) -> Void) -> Void
    /// Is Save waiting for the Security Extension's answer?
    @State private var isSaving = false
    /// Why the Security Extension didn't save the indicator, while its alert shows.
    @State private var refusal: String?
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
    ///   - isShipped: Does Mac Monitor ship an indicator, by its identity?
    ///   - set: The Mac's indicators, or `nil` to say none already marks what the preview finds.
    ///   - save: Keeps the indicator, then calls back with `nil` once the Mac's set has it, or with why it doesn't.
    ///   - delete: Removes it, or `nil` when it's new or can't be.
    ///   - about: Where it comes from and what it runs on, or `nil` when it's new.
    ///   - events: Events to open Start from an Event with as the editor opens, or none.
    ///   - openedEvents: Called once Start from an Event has opened with them.
    ///   - source: The event the indicator was already started from, by its id, or `nil`.
    init(indicator: Indicator, model: EventQueryModel?, collections: IndicatorCollections, canChange: Bool = true,
         runs: @escaping (Indicator.Rule.Kind) -> Bool, isShipped: @escaping (UUID) -> Bool = { _ in false },
         set: IndicatorSet? = nil, save: @escaping (Indicator, @escaping (String?) -> Void) -> Void,
         delete: ((Indicator) -> Void)? = nil,
         about: IndicatorAbout? = nil, events: [UUID] = [], openedEvents: @escaping () -> Void = {},
         source: UUID? = nil) {
        _indicator = State(initialValue: indicator)
        (startEvents, self.openedEvents, sourceEvent) = (events, openedEvents, source)
        _draft = State(initialValue: IndicatorRuleDraft(indicator.rule))
        opened = indicator
        self.model = model
        self.collections = collections
        self.canChange = canChange
        self.runs = runs
        self.isShipped = isShipped
        self.set = set
        self.save = save
        self.delete = delete
        self.about = about
    }

    var body: some View {
        let check = RuleCheck(indicator, collections: collections, opened: opened.rule)
        let context = RuleContext(check: check, collections: collections, canChange: canChange,
                                  chooseEvent: chooseEvent)
        let blocker = saveBlocker(check)
        let overlap = set.map { PreviewOverlap(set: $0, excluding: indicator.id, isShipped: isShipped) }
        let focusedSource = source.flatMap { draft.focus == $0.target ? $0.id : nil }
        BottomBarStack {
            GeometryReader { geometry in
                let width = geometry.size.width
                Form {
                    Group {
                        // In the form, so it lines up with the cards on every width.
                        Section {
                            IndicatorHeader(indicator: $indicator, canChange: canChange, isNew: about == nil,
                                            note: lookNote.flatMap {
                                                $0.look == Self.look(of: indicator) ? $0.text : nil
                                            })
                                .frame(minWidth: Self.cardWidth(in: width))
                                .firstInCard()
                                .listRowBackground(Color.clear)
                                .listRowInsets(EdgeInsets())
                        }
                        if !canChange {
                            Text("This Mac's indicators can't be changed now, so only how the event tables mark "
                                 + "this one can.")
                                .foregroundStyle(.secondary)
                                .firstInCard()
                        }
                        IndicatorDetails(indicator: $indicator, canChange: canChange)
                        IndicatorRuleSection(draft: rule, context: context, runs: runs, model: model,
                                             indicator: indicator, source: focusedSource, overlap: overlap)
                        if let about { IndicatorAboutSection(about: about) }
                    }
                    // A grouped form keeps its cards 704 points wide at most. Each row asks for the card's width.
                    .frame(minWidth: Self.cardWidth(in: width) - Self.rowInsets, alignment: .leading)
                    .modifier(CardSeparators())
                }
                .formStyle(.grouped)
                .environment(\.predicateSeenValues, model.map { model in { await model.seenValues(at: $0) } })
            }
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
        /// As wide as the window, up to the widest card and its margins, so a long rule has room.
        .frame(minWidth: 560, idealWidth: 1000, maxWidth: Self.cardMaxWidth + 2 * Self.formMargin,
               minHeight: 520, idealHeight: 900)
        .navigationTitle(indicator.name.trimmingCharacters(in: .whitespaces).isEmpty ? "New Indicator" : indicator.name)
        .background(WindowCloseGuard(isEdited: indicator != opened, found: { found in
            window = found
            // One size for every editor, kept between launches. A second editor open at once keeps its own.
            found.setFrameAutosaveName("IndicatorEditor")
        }) { _ in
            switch IndicatorEditing.closeAnswer(isEdited: indicator != opened, isSaving: isSaving) {
            case .close: return true
            case .ask: confirmsClose = true
            case .wait: break
            }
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
        .sheet(item: $factSheet) { sheet in
            EventFactSheet(start: sheet.events, target: sheet.target, draft: rule, runs: runs, model: model,
                           collections: collections, overlap: overlap) { choice in chose(choice, for: sheet.target) }
        }
        .onAppear {
            takeSourceEvent()
            guard !startedFromEvents, !startEvents.isEmpty, canChange else { return }
            startedFromEvents = true
            /// A new window shows a sheet once it's on screen, so the sheet waits a turn.
            DispatchQueue.main.async {
                factSheet = FactSheet(target: .event, events: startEvents)
                openedEvents()
            }
        }
        .alert("The Security Extension didn't save the indicator",
               isPresented: Binding { refusal != nil } set: { if !$0 { refusal = nil } }) {
            Button("OK") {}
        } message: {
            Text(refusal ?? "")
        }
        .alert("No events are recorded", isPresented: $hasNoEvents) {
            Button("OK") {}
        } message: {
            Text("Record some events or open a trace, then choose one to start from.")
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
    ///   and Escape ask before losing changes, as the close button does. Cancel, Escape and Save are off while a save
    ///   waits.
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
            Button("Cancel", role: .cancel) { window?.performClose(nil) }
                .keyboardShortcut(.cancelAction)
                .disabled(isSaving)
            Button("Save") { saveAndClose() }
                .keyboardShortcut(.defaultAction)
                .disabled(blocker != nil || isSaving)
                .help(blocker ?? "")
        }
    }

    /// Keep the indicator, and close the window once the Security Extension has it. The window doesn't close while
    /// it waits (``IndicatorEditing/closeAnswer(isEdited:isSaving:)``). A refusal, or no answer, shows here and the
    /// window stays open with the edits.
    private func saveAndClose() {
        guard !isSaving else { return }
        isSaving = true
        save(indicator) { reason in
            isSaving = false
            if let reason { refusal = reason } else { window?.close() }
        }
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
        if RepresentativeEvent.anyRecorded { factSheet = FactSheet(target: target, events: []) } else {
            hasNoEvents = true
        }
    }

    /// Take what Start from an Event wrote: the event the preview says it includes, and for an indicator that still
    /// looks new, the look of an indicator the event matched, which the header names.
    ///
    /// - Parameters:
    ///   - choice: What was chosen.
    ///   - target: The predicate one event's facts wrote.
    private func chose(_ choice: EventFactChoice, for target: IndicatorRuleDraft.PredicateTarget) {
        if case .sequence = choice { source = draft.focus.map { ($0, choice.source) } } else {
            source = (target, choice.source)
        }
        guard indicator.hasNewLook, let look = choice.look else { return }
        indicator.takeLook(from: look)
        lookNote = (Indicator.lookNote(from: look, events: choice.events), Self.look(of: indicator))
    }

    /// Take the event the indicator was already started from: the preview says whether the rule includes it, with a
    /// sequence's last step in focus, and the header names the indicator the event matched whose look it took.
    private func takeSourceEvent() {
        guard source == nil, let sourceEvent, let message = RepresentativeEvent.stored(sourceEvent) else { return }
        if case .sequence = draft.rule { draft.focusedStepID = draft.steps.last?.id }
        source = (draft.focus ?? .event, message.objectID)
        let look = Indicator.lookSource(among: IndicatorStore.shared.marks(for: message).indicators)
        guard let look, Self.look(of: look) == Self.look(of: indicator) else { return }
        lookNote = (Indicator.lookNote(from: look, events: indicator.rule.predicates.count), Self.look(of: indicator))
    }

    /// The space a grouped form keeps on each side of its cards.
    private static let formMargin: CGFloat = 20
    /// The space a grouped form keeps on both sides of a row, inside its card.
    private static let rowInsets: CGFloat = 20
    /// The widest a card gets, and so the window with its margins.
    private static let cardMaxWidth: CGFloat = 1_200

    /// - Parameter width: The form's width.
    /// - Returns: How wide each card is: the form's width less its margins, up to ``cardMaxWidth``.
    private static func cardWidth(in width: CGFloat) -> CGFloat {
        min(max(0, width - 2 * formMargin), cardMaxWidth)
    }

    /// - Parameter indicator: An indicator.
    /// - Returns: Its symbol, color, tactic and technique as one value, which the look note is about.
    private static func look(of indicator: Indicator) -> String {
        [indicator.symbol, "\(indicator.color)", "\(String(describing: indicator.tactic))", indicator.technique ?? ""]
            .joined(separator: "|")
    }

    /// Start from an Event as it opens: the predicate it writes and the events it selects.
    private struct FactSheet: Identifiable {
        let id = UUID()
        let target: IndicatorRuleDraft.PredicateTarget
        let events: [UUID]
    }
}
