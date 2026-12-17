//
//  EventSearch.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 10/23/26.
//

import SwiftUI
import AppKit
import Combine
import SutroESFramework


// MARK: - Search
/// The event tables' predicate search: the indicator filter and the predicate the tables are filtered by, and the
/// predicate editor's draft, saved predicates and recent ones. An event must match both the indicator filter and the
/// predicate. The search field's context narrows their matches. The indicator filter follows edits in Settings >
/// Indicators.
@MainActor
final class EventSearchController: ObservableObject {
    /// A predicate kept under a name, in the predicate editor's Saved list.
    struct SavedPredicate: Codable, Hashable, Identifiable {
        var name: String
        var source: String
        var id: String { name }
    }

    /// The predicate applied in the predicate editor.
    @Published private(set) var applied: StreamFilter.Predicate?
    /// The indicator filter, which the Filters sheet's indicator card switches. The predicate editor's footer names it
    /// while it filters, with a button to stop.
    @Published private(set) var indicator = IndicatorFilter()
    /// What the event tables are filtered by: the indicator filter and the applied predicate, joined by `AND`.
    @Published private(set) var recordPredicate: StreamFilter.Predicate?
    /// Is the predicate editor showing, beside the tables or in its own window?
    @Published var showsEditor = false
    /// Is the predicate editor in its own window (``PredicateEditorWindow``) rather than beside the tables?
    @Published var isPoppedOut = false
    /// A main window's queries, for the editor's footer wherever it is and the indicator editor's preview. They're the
    /// newest main window's. When it closes, another open main window's take their place, or none.
    @Published private(set) var queries: EventQueryModel?
    /// Each open main window's queries, oldest first.
    private var openQueries: [EventQueryModel] = []
    /// The predicate editor's text.
    @Published var draft = ""
    /// Is the predicate editor's text only white space?
    var isDraftBlank: Bool { draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
    /// Applied predicates, newest first.
    @Published private(set) var recents: [String]
    @Published private(set) var saved: [SavedPredicate]
    /// Rebuilds the indicator filter when the indicators change.
    private var indicatorsChange: AnyCancellable?

    /// The most recent predicates kept.
    private static let recentLimit = 10
    private enum Key {
        static let recents = "recentSearchPredicates", saved = "savedSearchPredicates"
        static let offeredStarters = "offeredStarterPredicates"
    }

    /// What Saved holds until a predicate is saved.
    static let starterPredicates = [
        SavedPredicate(name: "curl and wget", source: "process.executable.path ENDSWITH \"/curl\" "
                       + "OR process.executable.path ENDSWITH \"/wget\""),
        SavedPredicate(name: "Fake password prompts",
                       source: "event.exec.script_content CONTAINS[c] \"hidden answer\" "
                       + "OR event.exec.command_line CONTAINS[c] \"hidden answer\""),
        SavedPredicate(name: "Freshly compiled",
                       source: "ANY event.exec.target.codesigning_flag_names == \"CS_LINKER_SIGNED\""),
        SavedPredicate(name: "New executables", source: Indicator.newExecutablePredicate),
        SavedPredicate(name: "Plist modified indicator", source: RecordIndicators.exampleQuery),
        SavedPredicate(name: "Reflective loading", source: "es_event_type == \"ES_EVENT_TYPE_NOTIFY_EXEC\" AND "
                       + "SUBQUERY(correlated, $e, $e.target_path CONTAINS \"NSCreateObjectFileImageFromMemory\")"
                       + ".@count > 0"),
    ]

    /// Starter predicates added since a build that could save its own list, by name: each is added to a saved list
    /// once.
    private static let laterStarters = ["Plist modified indicator"]

    /// Starter predicates as earlier builds had them, by name. 3.0.0's New executables read five minutes, where its
    /// indicator read one second. 3.1.0's indicator search named Plist modified, which is Property list modified now.
    /// Fake password prompts read only a script's text before 3.3.0, which missed `osascript -e`'s.
    private static let earlierStarterSources = [
        "Fake password prompts": #"event.exec.script_content CONTAINS[c] "hidden answer""#,
        "New executables": "event.exec.executable_age_ms < 300000",
        "Plist modified indicator": #"ANY indicators.name ==[c] "Plist modified""#,
    ]

    /// Saved predicates, with an earlier build's starter predicate that was never edited swapped for this build's.
    ///
    /// - Parameter saved: The predicates as saved.
    /// - Returns: The predicates to offer.
    static func updatingStarters(_ saved: [SavedPredicate]) -> [SavedPredicate] {
        saved.map { predicate in
            guard earlierStarterSources[predicate.name] == predicate.source else { return predicate }
            return starterPredicates.first { $0.name == predicate.name } ?? predicate
        }
    }

    init(defaults: UserDefaults = .standard) {
        /// Read the schema's keys now, off the main thread, so the editor opens without reading them.
        DispatchQueue.global(qos: .utility).async {
            _ = RecordKeyLibrary.groups
        }
        recents = defaults.stringArray(forKey: Key.recents) ?? []
        saved = defaults.data(forKey: Key.saved).flatMap { try? JSONDecoder().decode([SavedPredicate].self, from: $0) }
            .map(Self.updatingStarters) ?? Self.starterPredicates
        addLaterStarters(defaults)
        /// After the change: `revision` publishes before it's set.
        indicatorsChange = IndicatorStore.shared.$revision.dropFirst().receive(on: DispatchQueue.main)
            .sink { [weak self] _ in
                guard let self else { return }
                layer(refreshed, with: applied)
            }
    }

    /// - Parameter model: The queries of a main window that just appeared.
    func attach(_ model: EventQueryModel) {
        openQueries.removeAll { $0 === model }
        openQueries.append(model)
        queries = model
    }

    /// - Parameter model: The queries of a main window that's closing.
    func detach(_ model: EventQueryModel) {
        openQueries.removeAll { $0 === model }
        if queries === model { queries = openQueries.last }
    }

    /// Show the predicate editor with the predicate applied, or the draft left in it.
    func showEditor() {
        if let applied { draft = applied.source }
        showsEditor = true
    }
    
    /// Show or hide the predicate editor (View > Predicate Editor, ⌥⌘F), or bring its window forward.
    ///
    /// - Parameter openWindow: Opens the editor's own window, when it's in one.
    func toggleEditor(_ openWindow: OpenWindowAction) {
        if isPoppedOut { return openWindow(id: ProjectSutroApp.predicateEditorWindow) }
        if showsEditor { showsEditor = false } else { showEditor() }
    }

    /// Why a predicate can't be applied.
    ///
    /// - Parameter source: The predicate.
    /// - Returns: The reason, or `nil` if it can be.
    func problem(with source: String) -> String? {
        do {
            _ = try StreamFilter.Predicate(source.trimmingCharacters(in: .whitespacesAndNewlines), for: .search)
            return nil
        } catch {
            return (error as? CommandLineUsageError)?.message ?? error.localizedDescription
        }
    }

    /// What the tables are filtered by, such as "showing only Any indicator, filtering by ...", or "showing only 3 of 40
    /// indicators" when some are unchecked. It's `nil` when neither is on.
    var summary: String? {
        let parts = [indicator.filtering(offered: IndicatorStore.shared.offered).map { "showing only \($0)" },
                     applied.map { "filtering by \(Self.oneLine($0.source))" }].compactMap { $0 }
        return parts.isEmpty ? nil : parts.joined(separator: ", ")
    }

    /// Filter the tables by a predicate, or by none when it's empty. A predicate that can't be applied changes
    /// nothing: the editor says why. The indicator filter stays.
    ///
    /// - Parameter source: The predicate.
    func apply(_ source: String) {
        let trimmed = source.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return clear() }
        guard let predicate = try? StreamFilter.Predicate(trimmed, for: .search),
              layer(refreshed, with: predicate) else { return }
        remember(trimmed)
    }

    /// Stop filtering by the applied predicate, and empty the predicate editor. The indicator filter stays.
    func clear() {
        layer(refreshed, with: nil)
        draft = ""
    }

    /// Show only the events of Any indicator, or stop. The applied predicate and the predicate editor stay. Stopping
    /// forgets which indicators were unchecked.
    ///
    /// - Parameter isOn: Should the tables show only the indicators' events?
    func filterByIndicators(_ isOn: Bool) {
        layer(indicator.switched(isOn, offered: IndicatorStore.shared.offered, for: .search), with: applied)
    }

    /// Check or uncheck indicators in Any indicator's list: the tables show the events of those that are checked.
    ///
    /// - Parameters:
    ///   - ids: The indicators' identities.
    ///   - isChecked: Should their events show?
    func checkIndicators(_ ids: [UUID], _ isChecked: Bool) {
        layer(indicator.checking(ids, isChecked, offered: IndicatorStore.shared.offered, for: .search), with: applied)
    }

    /// Filter the tables by the indicator filter and a predicate together. A filter no offered indicator matches is
    /// dropped, and stays on.
    ///
    /// - Parameters:
    ///   - next: The indicator filter, read from the indicators as they are now.
    ///   - predicate: The predicate applied in the editor.
    /// - Returns: Could they be parsed together? Nothing changes when they can't.
    @discardableResult
    private func layer(_ next: IndicatorFilter, with predicate: StreamFilter.Predicate?) -> Bool {
        let combined: StreamFilter.Predicate?
        do {
            combined = try StreamFilter.Predicate.all([next.predicate, predicate].compactMap { $0 }, for: .search)
        } catch {
            return false
        }
        indicator = next
        applied = predicate
        recordPredicate = combined
        return true
    }

    /// The indicator filter read again from the indicators as they are now, keeping what's unchecked.
    private var refreshed: IndicatorFilter {
        indicator.switched(indicator.isOn, offered: IndicatorStore.shared.offered, for: .search)
    }

    /// Add the starter predicates added since a saved list was written, once each: one deleted stays deleted.
    ///
    /// - Parameter defaults: Where Saved is kept.
    private func addLaterStarters(_ defaults: UserDefaults) {
        let offered = Set(defaults.stringArray(forKey: Key.offeredStarters) ?? [])
        let added = Self.starterPredicates.filter { starter in
            Self.laterStarters.contains(starter.name) && !offered.contains(starter.name)
                && !saved.contains { $0.name == starter.name }
        }
        defaults.set(Array(offered.union(Self.laterStarters)).sorted(), forKey: Key.offeredStarters)
        guard !added.isEmpty else { return }
        saved += added
        defaults.set(try? JSONEncoder().encode(saved), forKey: Key.saved)
    }

    /// Keep a predicate under a name in Saved, replacing one of the same name.
    ///
    /// - Parameters:
    ///   - name: Its name.
    ///   - source: The predicate.
    func save(_ name: String, source: String) {
        saved.removeAll { $0.name == name }
        saved.insert(SavedPredicate(name: name, source: source), at: 0)
        UserDefaults.standard.set(try? JSONEncoder().encode(saved), forKey: Key.saved)
    }

    /// - Parameter predicate: A saved predicate to forget.
    func delete(_ predicate: SavedPredicate) {
        saved.removeAll { $0 == predicate }
        UserDefaults.standard.set(try? JSONEncoder().encode(saved), forKey: Key.saved)
    }

    /// - Parameter source: A predicate just applied, to put first in Recent.
    private func remember(_ source: String) {
        recents.removeAll { $0 == source }
        recents.insert(source, at: 0)
        recents = Array(recents.prefix(Self.recentLimit))
        UserDefaults.standard.set(recents, forKey: Key.recents)
    }

    /// - Parameter source: A predicate, perhaps on several lines.
    /// - Returns: It on one line, its runs of white space as single spaces.
    static func oneLine(_ source: String) -> String {
        source.split(whereSeparator: \.isWhitespace).joined(separator: " ")
    }
}


// MARK: - Search field
/// Edit > Find... (⌘F): text with a find bar, such as Event Facts' JSON tab, shows it when it has the focus or when
/// its window has no event search field, and otherwise the main window's search field takes the focus.
@MainActor
enum FindCommand {
    static func perform() {
        guard let window = NSApp.keyWindow else { return }
        let frame = window.contentView?.superview ?? window.contentView
        let focused = (window.firstResponder as? NSTextView).flatMap { $0.usesFindBar ? $0 : nil }
        let search = frame?.firstDescendant(of: FixedWidthSearchField.self)
        let findable = window.contentView?.firstDescendant(of: NSTextView.self) {
            $0.usesFindBar && !$0.isHiddenOrHasHiddenAncestor
        }
        guard let textView = focused ?? (search == nil ? findable : nil) else {
            if let search { window.makeFirstResponder(search) }
            return
        }
        window.makeFirstResponder(textView)
        let item = NSMenuItem()
        item.tag = NSTextFinder.Action.showFindInterface.rawValue
        textView.performFindPanelAction(item)
    }
}

extension NSView {
    /// - Parameters:
    ///   - type: The kind of view.
    ///   - test: What else it must be.
    /// - Returns: The first view of that kind under this one, depth first, that passes the test.
    func firstDescendant<View: NSView>(of type: View.Type, where test: (View) -> Bool = { _ in true }) -> View? {
        for subview in subviews {
            if let view = subview as? View, test(view) { return view }
            if let view = subview.firstDescendant(of: type, where: test) { return view }
        }
        return nil
    }
}

/// The event tables' search field, AppKit's own, which filters by each event's context as you type, and with a
/// indicator filter or predicate applied narrows its matches.
struct EventSearchField: NSViewRepresentable {
    @Binding var text: String
    /// Is an indicator filter or predicate applied?
    let narrowsPredicate: Bool

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeNSView(context: Context) -> NSSearchField {
        let field = FixedWidthSearchField()
        field.delegate = context.coordinator
        field.sendsSearchStringImmediately = true
        field.maximumRecents = 0
        field.lineBreakMode = .byTruncatingTail
        context.coordinator.field = field
        return field
    }

    func updateNSView(_ field: NSSearchField, context: Context) {
        context.coordinator.parent = self
        if field.stringValue != text { field.stringValue = text }
        field.placeholderString = narrowsPredicate ? "Filter matches by context" : "Filter by context"
        field.toolTip = narrowsPredicate ? "Narrow the matches to events whose context contains this" : nil
    }

    @MainActor
    final class Coordinator: NSObject, NSSearchFieldDelegate {
        var parent: EventSearchField
        weak var field: NSSearchField?

        init(_ parent: EventSearchField) {
            self.parent = parent
        }

        func controlTextDidChange(_ notification: Notification) {
            guard let field else { return }
            parent.text = field.stringValue
        }
    }
}

/// A search field with no natural width: one that isn't editable asks for its whole text's, which pushes its
/// magnifying glass and clear button out of a toolbar item.
final class FixedWidthSearchField: NSSearchField {
    override var intrinsicContentSize: NSSize {
        NSSize(width: NSView.noIntrinsicMetric, height: super.intrinsicContentSize.height)
    }
}

