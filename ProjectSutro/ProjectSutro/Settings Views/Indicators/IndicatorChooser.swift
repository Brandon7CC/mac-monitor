//
//  IndicatorChooser.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/11/26.
//

import SwiftUI
import CoreData
import SutroESFramework


// MARK: - New Indicator sheet
/// The New Indicator sheet on Settings > Indicators, which Add Indicator and File > New Indicator open: where a new
/// indicator starts. Template offers a blank rule of each kind and common shapes (``IndicatorTemplateGrid``), or a
/// copy of an indicator the Mac has. Recorded Event offers the recorded events and their facts (``EventFactPicker``).
/// Choose opens the editor already filled in. The tab shown last is shown again, across launches.
struct IndicatorChooser: View {
    /// Where a new indicator can start.
    enum Tab: String, CaseIterable, Identifiable {
        case template, event

        var id: String { rawValue }

        /// What its segment says.
        var title: String {
            switch self {
            case .template: "Template"
            case .event: "Recorded Event"
            }
        }
    }

    /// The defaults key the tab shown last is kept under.
    static let tabKey = "indicatorChooser.tab"

    /// The tab shown last, Template the first time.
    static var rememberedTab: Tab {
        UserDefaults.standard.string(forKey: tabKey).flatMap(Tab.init) ?? .template
    }

    /// The tactic a blank starts in: the one Settings > Indicators shows, or `nil`.
    let tactic: Indicator.Tactic?
    /// The main window's queries, for the facts' preview, or `nil` with no main window.
    let model: EventQueryModel?
    /// Opens the editor on what was chosen.
    let open: (IndicatorEditing) -> Void

    @ObservedObject private var store = IndicatorStore.shared
    @Environment(\.dismiss) private var dismiss
    @AppStorage(IndicatorChooser.tabKey) private var tab: Tab = .template
    /// The template card picked, One Event to start.
    @State private var template: IndicatorTemplate? = IndicatorTemplate.blanks.first
    /// The indicator to start from a copy of, which stands in for a card while it's picked.
    @State private var copy: Indicator?
    /// What the recorded event's facts write, or `nil` while they write nothing usable.
    @State private var eventChoice: EventFactChoice?

    var body: some View {
        VStack(spacing: 14) {
            Text("New Indicator").font(.headline)
            SegmentedSwitch(segments: Tab.allCases.map { ($0, $0.title) }, selection: tab, label: "Start from") {
                tab = $0
            }
            .fixedSize()
            content.frame(maxWidth: .infinity, maxHeight: .infinity)
            bar
        }
        .padding(20)
        .frame(width: 720)
        .frame(minHeight: 520, idealHeight: 600)
        /// The request lasts while the sheet shows, so Settings opens again on Indicators until it closes.
        .onDisappear { store.chooserRequest = nil }
    }

    /// The tab's choices.
    @ViewBuilder private var content: some View {
        switch tab {
        case .template:
            IndicatorTemplateGrid(selection: Binding { copy == nil ? template : nil } set: { picked in
                template = picked
                copy = nil
            }, blocker: { kindBlocker($0.kind) }, choose: { finish(.new(indicator(from: $0))) })
        case .event:
            /// Show in Settings closes the sheet, so the indicator it shows is in sight.
            EventFactPicker(start: [], model: model, collections: store.collections,
                            overlap: PreviewOverlap(set: store.set, excluding: nil, isShipped: store.isShipped,
                                                    showingInSettings: { dismiss() }),
                            choice: $eventChoice)
        }
    }

    /// The row under the choices: why Choose is off, or on Template the indicator to copy, then Cancel and Choose.
    private var bar: some View {
        HStack {
            if let blocker {
                Text(blocker).foregroundStyle(.secondary).lineLimit(2).help(blocker)
            } else if tab == .template {
                Text("Or start from a copy of").foregroundStyle(.secondary)
                copyMenu
            }
            Spacer()
            Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
            Button("Choose") { chosen.map(finish) }
                .keyboardShortcut(.defaultAction)
                .disabled(!canChoose)
                .help(blocker ?? "")
        }
    }

    /// The Mac's indicators by name. Picking one picks no card.
    private var copyMenu: some View {
        Menu(copy?.name ?? "an Indicator") {
            ForEach(store.indicators.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }) { one in
                Button(one.name) { copy = one }
            }
        }
        .fixedSize()
        .disabled(store.indicators.isEmpty)
    }

    /// Why what's picked can't be chosen: a template's or a recorded event's rule of a kind the Security Extension
    /// doesn't run. `nil` otherwise.
    private var blocker: String? {
        switch tab {
        case .template:
            return copy == nil ? template.flatMap { kindBlocker($0.kind) } : nil
        case .event:
            guard case .sequence = eventChoice else { return nil }
            return kindBlocker(.sequence)
        }
    }

    /// - Parameter kind: A kind of rule.
    /// - Returns: Why a rule of that kind can't be chosen, or `nil` when the Security Extension runs it.
    private func kindBlocker(_ kind: Indicator.Rule.Kind) -> String? {
        store.engine.runs(kind) ? nil : IndicatorEngine.olderNotice(than: kind.since, running: kind.plural)
    }

    /// Is there something to choose on the tab shown, which the Security Extension runs?
    private var canChoose: Bool {
        guard blocker == nil else { return false }
        return tab == .template ? copy != nil || template != nil : eventChoice != nil
    }

    /// What Choose opens the editor on, or `nil` with nothing chosen.
    private var chosen: IndicatorEditing? {
        guard canChoose else { return nil }
        switch tab {
        case .template:
            if let copy { return .new(copy.startingCopy()) }
            return template.map { .new(indicator(from: $0)) }
        case .event:
            guard let eventChoice else { return nil }
            var indicator = Indicator.new()
            switch eventChoice {
            case .predicate(let predicate, _, _): indicator.rule = .event(predicate)
            case .sequence(let sequence, _, _): indicator.rule = .sequence(sequence)
            }
            if let look = eventChoice.look { indicator.takeLook(from: look) }
            return .new(indicator, source: RepresentativeEvent.uuid(of: eventChoice.source))
        }
    }

    /// - Parameter template: A template.
    /// - Returns: Its new indicator. A blank starts in the tactic Settings shows, and a shape in none.
    private func indicator(from template: IndicatorTemplate) -> Indicator {
        template.indicator(tactic: template.isBlank ? tactic : nil)
    }

    /// Open the editor on what was chosen, and close.
    ///
    /// - Parameter editing: The new indicator's editor.
    private func finish(_ editing: IndicatorEditing) {
        open(editing)
        dismiss()
    }
}
