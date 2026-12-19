//
//  IndicatorsSettingsView.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 10/25/26.
//

import SwiftUI
import SutroESFramework


// MARK: - Settings > Indicators
/// Settings > Indicators: what Event Facts points out, each a predicate on an event's record, as a card in Correlation
/// (among the events of the process an exec created) and Groups (among a group's execs), and what marks events in the
/// tables. Mac Monitor's own are there to start, to change, turn off, or restore. They're grouped by MITRE ATT&CK
/// tactic, and laid out as Settings > Subscriptions lays out events (``SettingsCatalog``): the list beside the sections
/// picks every indicator, a tactic that has one, those with none, those off, or those whose symbol marks the tables
/// (``IndicatorScope``), and a search finds them in all. Each indicator's row has its severity and its switch, and
/// clicking it edits it in a window of its own (``IndicatorEditorWindow``). Export writes the indicators listed, or
/// one, to a JSON file to share, and Import adds a file's (``IndicatorsFile``). Add Indicator is the pane's prominent
/// button, which asks where the new one starts (``IndicatorChooser``), with Import, Export and Restore Defaults in the
/// More menu beside it. A row's menu deletes an indicator after asking, as its editor does. The Collections row at the
/// bottom of the list shows the Mac's collections instead (``IndicatorsPage``, ``IndicatorCollectionsSections``).
///
/// The indicators are the Mac's, which the Security Extension keeps and runs on every event, for every user: each
/// change is asked of it. Where each shows, in Correlation, Groups and the tables, is this user's. While this Mac
/// Monitor may not change them, because another owns the event stream, the Security Extension is older than 3.1, or a
/// newer Mac Monitor saved them, they show read-only, with why. A user's Mac Monitor 3.0 indicators are offered once
/// (``IndicatorImportBanner``). While a newer indicator pack is out, a line says so, with Install
/// (``IndicatorPackBanner``). Both are the form's first sections, which scroll with it.
struct IndicatorsSettingsView: View {
    @ObservedObject private var store = IndicatorStore.shared
    /// Opens an indicator's editor in its own window.
    @Environment(\.openWindow) private var openWindow
    @State private var confirmsRestore = false
    /// The indicator a row's menu deletes, while it asks first.
    @State private var deleting: Indicator?
    /// What's typed in the search field, matched against each indicator's name, description, predicate and tactic.
    @State private var query = ""
    /// The row picked in the list: a row of indicators, or Collections.
    @State private var page: IndicatorsPage = .start
    /// The collection being added or changed, while its sheet is open.
    @State private var editingCollection: CollectionEditing?
    /// The pack's collection being shown, while its sheet is open.
    @State private var shownCollection: IndicatorCollectionRow?
    /// The indicators being exported.
    @State private var exporting: IndicatorsFile?
    @State private var importing = false
    /// What an import did, or why it couldn't.
    @State private var imported: (title: String, message: String)?
    /// A file Import read that replaces collections the Mac has with other entries, while it asks first.
    @State private var replacing: IndicatorExchange.Contents?
    /// The indicator to scroll the sections to, until they have.
    @State private var revealed: AnyHashable?
    /// The newer indicator pack being offered, while its sheet is open.
    @State private var packOffer: IndicatorPackOffer?

    var body: some View {
        let scope = page.scope ?? .all
        let cards = page.scope == nil ? [] : IndicatorCard.cards(of: store.indicators, in: scope, search: query)
        let canChange = store.canChangeIndicators
        SettingsPage(pane: .indicators) {
            HStack(spacing: 10) {
                if page.scope == nil {
                    Text(IndicatorCollectionRow.pageSummary(of: store.set, unreadable: store.unreadableCollections,
                                                            useCounts: store.collectionUseCounts))
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button("Add Collection…") { editingCollection = CollectionEditing(collection: nil) }
                        .buttonStyle(.borderedProminent)
                        .disabled(collectionLock != nil)
                } else {
                    Text(summary).foregroundStyle(.secondary).lineLimit(1).help(summary)
                    Spacer()
                    moreMenu(exporting: cards.flatMap(\.indicators))
                    Button("Add Indicator…") { store.requestChooser(nil) }
                        .buttonStyle(.borderedProminent)
                        .disabled(!canChange)
                }
            }
            SettingsCatalog(query: $query, prompt: page.prompt, selection: Binding {
                page.listSelection(search: query)
            } set: { picked in
                guard let picked else { return }
                page = picked
                query = ""
            }, empty: emptyText(cards), reveal: $revealed) {
                let groups = page.groups(for: store.indicators, search: query)
                ForEach(Array(groups.enumerated()), id: \.offset) { offset, group in
                    SettingsClassGroup(isDivided: offset > 0) { ForEach(group, id: \.self, content: scopeRow) }
                }
                SettingsClassGroup { collectionsRow }
            } sections: {
                banners
                if page.scope == nil {
                    IndicatorCollectionsSections(store: store, search: query, canChange: collectionLock == nil) {
                        editingCollection = CollectionEditing(collection: $0)
                    } show: {
                        shownCollection = $0
                    }
                } else {
                    ForEach(cards) { card in
                        SettingsClassSection(header: header(card), items: card.indicators,
                                             footer: card.id == cards.last?.id ? Self.predicateNote : nil, row: row)
                    }
                }
            }
        }
        .modifier(IndicatorChooserPresenter(tactic: scope.shown(search: query).tactic))
        .sheet(item: $editingCollection) { editing in
            IndicatorCollectionSheet(collection: editing.collection, store: store, lock: collectionLock)
        }
        .sheet(item: $shownCollection) { row in
            BuiltInCollectionSheet(row: row, users: store.set.users(of: row.collection.name))
        }
        .fileExporter(isPresented: Binding { exporting != nil } set: { if !$0 { exporting = nil } },
                      document: exporting, contentType: .json, defaultFilename: exporting?.defaultName) { _ in }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.json]) { result in
            Self.importFile(result, into: store, confirm: { replacing = $0 }) { imported = ($0, $1) }
        }
        .confirmationDialog(replacing.flatMap(store.replacementQuestion(importing:))?.title ?? "",
                            isPresented: Binding { replacing != nil } set: { if !$0 { replacing = nil } },
                            presenting: replacing) { contents in
            Button("Replace and Import", role: .destructive) {
                Self.importContents(contents, replacing: true, into: store) { imported = ($0, $1) }
            }
        } message: { contents in
            Text(store.replacementQuestion(importing: contents)?.message ?? "")
        }
        .alert(imported?.title ?? "", isPresented: Binding { imported != nil } set: { if !$0 { imported = nil } }) {
            Button("OK") {}
        } message: {
            Text(imported?.message ?? "")
        }
        .indicatorPackOffer($packOffer)
        .alert("The Security Extension didn't change the indicators",
               isPresented: Binding { store.engine.failure != nil } set: { if !$0 { store.engine.failure = nil } }) {
            Button("OK") {}
        } message: {
            Text(store.engine.failure ?? "")
        }
        .confirmationDialog("Restore Mac Monitor's indicators?", isPresented: $confirmsRestore) {
            Button("Restore Defaults", role: .destructive) { store.restoreDefaults() }
        } message: {
            Text("Indicators anyone added or changed are removed for every user of this Mac, and where each shows is "
                 + "put back for you.")
        }
        .confirmationDialog(deleting.map { deleteQuestion(for: $0).title } ?? "",
                            isPresented: Binding { deleting != nil } set: { if !$0 { deleting = nil } },
                            presenting: deleting) { indicator in
            Button("Delete", role: .destructive) { store.delete(indicator) }
        } message: { indicator in
            Text(deleteQuestion(for: indicator).message)
        }
        /// A row that's gone, such as the tactic the last of its indicators moved from, shows them all. The
        /// Collections page stays.
        .onChange(of: Array(IndicatorScope.groups(for: store.indicators).joined())) { rows in
            page = page.keeping(rows)
        }
        /// Changes `macmonitor` or another user made, and the indicator Event Facts asked to show.
        .onAppear {
            store.engine.refresh()
            takeRevealRequest()
            lookForPackEffect()
        }
        .onChange(of: store.engine.pack?.available) { _ in lookForPackEffect() }
        .onChange(of: store.revealRequest) { _ in takeRevealRequest() }
    }

    /// - Parameter indicator: An indicator to delete.
    /// - Returns: What deleting it asks first, saying Restore Defaults brings it back when it's in the baseline.
    private func deleteQuestion(for indicator: Indicator) -> (title: String, message: String) {
        IndicatorsPage.deleteQuestion(for: indicator, isShipped: store.isShipped(indicator.id))
    }

    /// Learn what the newer pack would do, for the line that says it's out, unless that's known. Only while the Mac
    /// looks for packs on its own: with updates off, GitHub is asked when someone says to.
    private func lookForPackEffect() {
        let engine = store.engine
        guard let available = engine.pack?.available, engine.packOffer?.sequence != available,
              engine.pack?.mode != .off else { return }
        engine.lookForPack()
    }

    /// Offer the newer pack: what a look already said of it, or what one says now.
    ///
    /// - Parameter available: The newer pack's release.
    private func offerPack(_ available: Int) {
        if let offer = store.engine.packOffer, offer.sequence == available { return packOffer = offer }
        store.engine.lookForPack { look in
            switch look {
            case .newer(let offer): packOffer = offer
            case .upToDate: imported = ("There's no newer indicator pack", "This Mac has the newest one.")
            case .failed(let reason): imported = ("The indicator pack couldn't be checked", reason)
            }
        }
    }

    /// Show the indicator Event Facts' Indicators popover asked for: its tactic, scrolled to its row, on the
    /// indicators page.
    private func takeRevealRequest() {
        guard let id = store.revealRequest else { return }
        store.revealRequest = nil
        guard let indicator = store.indicators.first(where: { $0.id == id }) else { return }
        query = ""
        page = .indicators(indicator.tactic.map(IndicatorScope.tactic) ?? .noTactic)
        revealed = AnyHashable(indicator.id)
    }

    /// Why the Mac's collections can't be changed now, or `nil` when they can: the Security Extension is older than
    /// 3.4, or the indicators can't be changed.
    private var collectionLock: String? {
        if !store.runsCollections {
            return IndicatorEngine.olderNotice(than: IndicatorCollections.since, running: "collections")
        }
        return store.canChangeIndicators ? nil : "This Mac's collections can't be changed now."
    }

    /// Why the indicators can't be changed here, or what the Security Extension says about them, if anything. On the
    /// Collections page, why collections can't be added or changed comes first.
    private var notice: String? {
        let engine = store.engine
        if page.scope == nil, !store.runsCollections { return collectionLock }
        if let notice = engine.notice { return notice }
        guard !store.canChangeIndicators, engine.connection == .connected else { return nil }
        return "Another Mac Monitor owns the event stream, so it alone may change this Mac's indicators. Where each "
            + "shows is yours to change."
    }

    /// How many are on, and how many draw their symbol in the tables.
    private var summary: String {
        let on = store.indicators.filter(\.isEnabled)
        return "\(on.count) of \(store.indicators.count) on, \(on.filter(\.showsInTables).count) with "
            + "their symbol in the event tables"
    }

    /// What every indicator's predicate is, under the last section.
    private static let predicateNote = "An indicator's predicate compares one event's record, as macmonitor stream "
        + "--predicate does. A sequence has a predicate for each step, and a threshold counts the events its "
        + "predicate matches. The Security Extension runs every indicator that's on as it captures each event, for "
        + "every user of this Mac. Settings > Telemetry Schema describes every key."

    /// - Parameter cards: The indicators page's cards.
    /// - Returns: What the sections say when the page shows nothing, or `nil` while it shows something.
    private func emptyText(_ cards: [IndicatorCard]) -> String? {
        guard let scope = page.scope else {
            let rows = IndicatorCollectionRow.rows(of: store.set, search: query, useCounts: store.collectionUseCounts)
            let unreadable = IndicatorCollectionRow.unreadable(store.unreadableCollections, search: query)
            let builtIn = IndicatorCollectionRow.builtInRows(of: store.set, search: query,
                                                       useCounts: store.builtInCollectionUseCounts)
            return IndicatorCollectionRow.emptyText(rows, unreadable: unreadable, search: query, builtIn: builtIn)
        }
        return IndicatorCard.emptyText(cards, in: scope, search: query)
    }

    /// - Parameter row: A row of the list of classes.
    /// - Returns: It, with how many of its indicators are on, picked by clicking, which stops the search.
    private func scopeRow(_ row: IndicatorScope) -> some View {
        SettingsClassRow(title: row.title, symbol: row.symbol, tint: row.tint, isBold: row == .all,
                         count: row.count(of: store.indicators, search: page.indicatorSearch(query)), unit: "on")
            .tag(IndicatorsPage.indicators(row))
            .help(row.tactic.map { "\($0.name), ATT&CK tactic \($0.identifier)" } ?? row.title)
    }

    /// The Collections row, in a group of its own at the bottom of the list, with how many collections its page
    /// lists, the pack's too, or on its page while searching, how many the search finds. Picking it stops the search.
    private var collectionsRow: some View {
        let search = page.scope == nil ? query : ""
        return SettingsClassRow(title: IndicatorsPage.collectionsTitle, symbol: IndicatorsPage.collectionsSymbol,
                                tint: IndicatorsPage.collectionsTint, isBold: false,
                                count: IndicatorCollectionRow.count(of: store.set,
                                                                    unreadable: store.unreadableCollections,
                                                                    search: search),
                                unit: "collections")
            .tag(IndicatorsPage.collections)
            .help("Named sets of values that indicators use as key_path IN $name")
    }

    /// The offers and the notice, each a section at the top of the form while it shows.
    @ViewBuilder private var banners: some View {
        if let offer = store.importOffer {
            Section {
                IndicatorImportBanner(offer: offer, canChange: store.canChangeIndicators, take: store.takeImportOffer,
                                      decline: store.declineImportOffer)
            }
        }
        if let available = store.engine.pack?.available {
            Section {
                IndicatorPackBanner(sequence: available, offer: store.engine.packOffer,
                                    isLooking: store.engine.isLookingForPack) { offerPack(available) }
            }
        }
        if let notice {
            Section {
                Label(notice, systemImage: store.canChangeIndicators ? "info.circle.fill" : "lock.fill")
                    .font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
            }
        }
    }

    /// Import, Export and Restore Defaults, which are seldom used, in one menu beside Add Indicator.
    ///
    /// - Parameter listed: The indicators listed, which Export saves.
    /// - Returns: The menu, an ellipsis.
    private func moreMenu(exporting listed: [Indicator]) -> some View {
        let canChange = store.canChangeIndicators
        return Menu {
            Button("Import…") { importing = true }
                .disabled(!canChange)
                .help("Add indicators from a JSON file to this Mac's")
            Button("Export…") { exporting = IndicatorsFile(listed, set: store.set) }
                .disabled(listed.isEmpty)
                .help("Save the indicators listed to a JSON file to share")
            Divider()
            Button("Restore Defaults…", role: .destructive) { confirmsRestore = true }
                .disabled(store.isDefault || !canChange)
        } label: {
            Image(systemName: "ellipsis.circle")
        }
        .menuStyle(.button)
        .buttonStyle(.borderless)
        .menuIndicator(.hidden)
        .fixedSize()
        .help("More")
        .accessibilityLabel("More")
    }

    /// - Parameter card: A tactic's indicators, or those with none.
    /// - Returns: Its section's header, which counts and turns on or off every one of the tactic's, as Subscriptions'
    ///   does a class's events. Its Turn All is off-limits while the Mac's indicators can't be changed.
    private func header(_ card: IndicatorCard) -> SettingsClassHeader {
        SettingsClassHeader(title: card.title, identifier: card.tactic?.identifier,
                            symbol: card.tactic?.symbol ?? IndicatorScope.noTactic.symbol,
                            tint: card.tactic?.tint ?? IndicatorScope.noTactic.tint, detail: card.summary,
                            allOn: card.allOn, canTurnAll: store.canChangeIndicators) { on in
            store.setEnabled(card.whole, on)
        }
    }

    /// - Parameter indicator: An indicator.
    /// - Returns: Its row, with its menu.
    private func row(_ indicator: Indicator) -> some View {
        let canChange = store.canChangeIndicators
        let problem = store.sensorProblem(of: indicator)
        return IndicatorRow(indicator: indicator, sensorProblem: problem, canChange: canChange,
                            save: { store.save($0, from: indicator) }, edit: { edit(.existing(indicator)) })
            /// What Show in Settings scrolls to.
            .id(AnyHashable(indicator.id))
            .contextMenu {
                Button { edit(.existing(indicator)) } label: { Label("Edit…", systemImage: "pencil") }
                Button {
                    exporting = IndicatorsFile([indicator], set: store.set)
                } label: {
                    Label("Export…", systemImage: "square.and.arrow.up")
                }
                Button {
                    var copy = indicator
                    copy.id = UUID()
                    copy.name += " copy"
                    store.save(copy, from: nil)
                } label: {
                    Label("Duplicate", systemImage: "plus.square.on.square")
                }
                .disabled(!canChange)
                Divider()
                Button(role: .destructive) { deleting = indicator } label: { Label("Delete…", systemImage: "trash") }
                    .disabled(!canChange)
            }
    }

    /// Open an indicator's editor in its own window, or bring forward the one editing it already.
    ///
    /// - Parameter editing: The indicator, and whether it's new.
    private func edit(_ editing: IndicatorEditing) {
        openWindow(value: editing)
    }
}
