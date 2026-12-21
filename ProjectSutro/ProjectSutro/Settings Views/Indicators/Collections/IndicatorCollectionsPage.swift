//
//  IndicatorCollectionsPage.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/9/26.
//

import SwiftUI
import SutroESFramework


// MARK: - Collections page
/// Settings > Indicators' Collections page, which the Collections row at the bottom of the list shows: the Mac's
/// collections in name order, each with what it holds, how many entries, and how many indicators use it, and the
/// saved collections the Security Extension can't read, by name, each with Remove. The search finds collections.
/// Clicking a collection opens its sheet (``IndicatorCollectionSheet``), and clicking one of the pack's shows it
/// (``BuiltInCollectionSheet``).
struct IndicatorCollectionsSections: View {
    @ObservedObject var store: IndicatorStore
    /// What's typed in the search field.
    let search: String
    /// May the Mac's collections be changed?
    let canChange: Bool
    /// Opens a collection's sheet.
    let open: (IndicatorCollection) -> Void
    /// Shows one of the pack's collections.
    let show: (IndicatorCollectionRow) -> Void

    var body: some View {
        let useCounts = store.collectionUseCounts
        let rows = IndicatorCollectionRow.rows(of: store.set, search: search, useCounts: useCounts)
        let unreadable = IndicatorCollectionRow.unreadable(store.unreadableCollections, search: search)
        if !rows.isEmpty {
            let summary = IndicatorCollectionRow.summary(of: store.set, unreadable: store.unreadableCollections,
                                                         useCounts: useCounts)
            SettingsClassSection(header: SettingsClassHeader(title: IndicatorsPage.collectionsTitle,
                                                             symbol: IndicatorsPage.collectionsSymbol,
                                                             tint: IndicatorsPage.collectionsTint,
                                                             detail: summary),
                                 items: rows, footer: unreadable.isEmpty ? Self.footer : nil, row: row)
        }
        let builtIn = IndicatorCollectionRow.builtInRows(of: store.set, search: search,
                                                       useCounts: store.builtInCollectionUseCounts)
        if !builtIn.isEmpty {
            Section {
                ForEach(builtIn) { row in BuiltInCollectionRow(row: row) { show(row) } }
            } header: {
                Text(Self.builtInTitle)
            } footer: {
                Text("The indicators pack carries these, so they can't be changed here. A collection of this Mac's "
                     + "with the same name is used instead.")
            }
        }
        if !unreadable.isEmpty {
            Section {
                ForEach(unreadable, id: \.self) { name in
                    UnreadableCollectionRow(name: name, canChange: canChange) {
                        store.deleteUnreadableCollection(named: name)
                    }
                }
            } header: {
                Text("Can't Be Read")
            } footer: {
                Text("The Security Extension can't read these, so they're kept as they were saved. "
                     + Self.footer)
            }
        }
    }

    /// The heading over the collections the indicators pack carries.
    static let builtInTitle = "From the indicators pack"

    /// What every collection is for, under the last section.
    private static let footer = "An indicator's predicate uses a collection as key_path IN $name."

    /// - Parameter row: A collection's row.
    /// - Returns: Its symbol for what it holds, its name, what it holds and how many entries, and how many
    ///   indicators use it, then the edit button every row has. Clicking anywhere on it opens its sheet. Its
    ///   description is its help.
    private func row(_ row: IndicatorCollectionRow) -> some View {
        let collection = row.collection
        return SettingsItemRow(title: collection.name, symbol: collection.holds.symbol,
                               tint: IndicatorsPage.collectionsTint, open: { open(collection) }) {
        } details: {
            Text(row.summary).font(.caption).foregroundStyle(.secondary).lineLimit(1)
        } accessory: {
            Text(row.usage).font(.callout).foregroundStyle(.secondary)
            SettingsEditButton(name: collection.name) { open(collection) }
        }
        .font(.body.monospaced())
        .help(collection.description.isEmpty ? "Edit \(collection.name)" : collection.description)
    }
}


/// A collection the indicators pack carries: its name, what it holds, and how many indicators use it, or that it's
/// conflicting, then the button that shows it. Clicking anywhere on it shows it too, so its name isn't selectable
/// text here, which would take the click: the sheet's is. Nothing on it changes it.
private struct BuiltInCollectionRow: View {
    let row: IndicatorCollectionRow
    /// Shows the collection's entries and the indicators that use it.
    let show: () -> Void

    var body: some View {
        HStack {
            Label {
                VStack(alignment: .leading, spacing: 2) {
                    Text(row.collection.name).font(.body.monospaced())
                    Text(row.summary).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                }
            } icon: {
                Image(systemName: row.collection.holds.symbol).foregroundStyle(IndicatorsPage.collectionsTint)
            }
            Spacer()
            Text(row.usage).font(.callout).foregroundStyle(row.isConflicting ? .orange : .secondary)
            Button(action: show) { Image(systemName: "info.circle") }
                .buttonStyle(.borderless)
                .foregroundStyle(.secondary)
                .accessibilityLabel("Show \(row.collection.name)")
        }
        .contentShape(Rectangle())
        .onTapGesture(perform: show)
        .help(row.isConflicting ? IndicatorCollectionRow.conflictHelp
              : row.collection.description.isEmpty ? row.collection.name : row.collection.description)
    }
}


/// A saved collection the Security Extension can't read: its name, and Remove, which asks first.
private struct UnreadableCollectionRow: View {
    let name: String
    /// May the Mac's collections be changed?
    let canChange: Bool
    let remove: () -> Void
    @State private var confirmsRemove = false

    var body: some View {
        HStack {
            Text(name).font(.body.monospaced()).textSelection(.enabled)
            Spacer()
            Button("Remove…", role: .destructive) { confirmsRemove = true }
                .destructiveLabel()
                .disabled(!canChange)
        }
        .confirmationDialog("Remove $\(name)?", isPresented: $confirmsRemove) {
            Button("Remove", role: .destructive, action: remove)
        } message: {
            Text("It's removed for every user of this Mac. An indicator that uses it keeps it from being removed.")
        }
    }
}


// MARK: - Symbols
extension IndicatorsPage {
    /// The Collections row's SF Symbol.
    static let collectionsSymbol = "tray.2.fill"
    /// The Collections row's color, and every collection's.
    static let collectionsTint = Color.indigo
}


extension IndicatorCollection.Holds {
    /// A collection's SF Symbol, by what it holds.
    var symbol: String {
        switch self {
        case .paths: "folder"
        case .processes: "gearshape.2"
        case .fileTypes: "doc"
        case .commandLines: "terminal"
        case .hosts: "network"
        case .other: "list.bullet"
        }
    }
}


/// A collection to add or change, as its sheet opens.
struct CollectionEditing: Identifiable {
    let id = UUID()
    /// The collection, or `nil` to add one.
    let collection: IndicatorCollection?
}
