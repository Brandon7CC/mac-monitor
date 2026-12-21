//
//  BuiltInCollectionSheet.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/19/26.
//

import SwiftUI
import SutroESFramework


// MARK: - A pack collection's sheet
/// A collection the indicators pack carries, to read: its name, what it holds, its description and whether it
/// ignores case, its entries, and the indicators that use it, in the order a collection of the Mac's has them in its
/// sheet (``IndicatorCollectionSheet``). Its text can be selected and copied. Nothing on it changes it.
struct BuiltInCollectionSheet: View {
    @Environment(\.dismiss) private var dismiss
    /// The collection's row on the Collections page.
    let row: IndicatorCollectionRow
    /// The indicators that name it, in Settings' order.
    let users: [Indicator]

    var body: some View {
        let collection = row.collection
        VStack(spacing: 0) {
            Form {
                Text(Self.notice).foregroundStyle(.secondary)
                Section {
                    LabeledContent("Name") { Text(collection.name).font(.body.monospaced()) }
                    LabeledContent("Holds", value: collection.holds.title)
                    if !collection.description.isEmpty {
                        Text(collection.description)
                    }
                    LabeledContent("Ignore case", value: collection.caseInsensitive ? "Yes" : "No")
                } footer: {
                    Text("Indicators use it as key_path IN $\(collection.name).").foregroundStyle(.secondary)
                }
                Section("Entries") {
                    ForEach(Array(collection.entries.enumerated()), id: \.offset) { _, entry in
                        HStack(alignment: .firstTextBaseline, spacing: 8) {
                            Text(entry.kind.title).foregroundStyle(.secondary)
                                .frame(width: Self.kindWidth, alignment: .leading)
                            Text(entry.value).font(.callout.monospaced())
                        }
                        .help(entry.kind.help)
                    }
                }
                Section("Used by") {
                    if row.isConflicting {
                        Text(IndicatorCollectionRow.conflictHelp).foregroundStyle(.secondary)
                    } else if users.isEmpty {
                        Text("No indicator uses it.").foregroundStyle(.secondary)
                    }
                    ForEach(row.isConflicting ? [] : users) { Text($0.name) }
                }
            }
            .formStyle(.grouped)
            .textSelection(.enabled)
            Divider()
            HStack {
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }
            .padding(.horizontal, 20).padding(.vertical, 12)
        }
        .frame(minWidth: 520, idealWidth: 560, maxWidth: 760, minHeight: 320, idealHeight: 440, maxHeight: 860)
    }

    /// Why nothing on the sheet can be changed.
    private static let notice = "The indicators pack carries this collection, so it can't be changed here. "
        + "A collection of this Mac's with the same name is used instead."
    /// How wide the column of how each entry matches is, which fits the longest.
    private static let kindWidth: CGFloat = 190
}
