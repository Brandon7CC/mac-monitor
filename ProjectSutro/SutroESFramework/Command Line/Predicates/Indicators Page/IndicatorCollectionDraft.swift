//
//  IndicatorCollectionDraft.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - A collection as its sheet edits it
/// A collection being added or changed in Settings: its fields, and its entries as rows that each keep an id while
/// the sheet is open. A row goes by its id, not its place, so the field being typed in keeps its value when a row
/// above it is removed. What it holds now is ``collection``, and ``IndicatorCollectionCheck`` says what's wrong with
/// it.
public struct IndicatorCollectionDraft: Equatable {
    /// One entry, with the id its row goes by.
    public struct Row: Identifiable, Hashable {
        public let id: UUID
        public var entry: IndicatorCollection.Entry
    }

    /// What a predicate calls it after `$`.
    public var name: String
    /// What it holds and why.
    public var description: String
    /// What its values are.
    public var holds: IndicatorCollection.Holds
    /// Does every entry ignore case?
    public var caseInsensitive: Bool
    /// Its entries, in order.
    public private(set) var rows: [Row]
    /// The collection as the sheet opened it, or `nil` for a new one.
    public let original: IndicatorCollection?

    /// - Parameter collection: The collection to change, or `nil` to add one, which starts with one empty entry
    ///   that's matched as it is.
    public init(_ collection: IndicatorCollection?) {
        original = collection
        let start = collection ?? IndicatorCollection(name: "", entries: [.init(.literal, "")])
        (name, description, holds) = (start.name, start.description, start.holds)
        caseInsensitive = start.caseInsensitive
        rows = start.entries.map { Row(id: UUID(), entry: $0) }
    }

    /// The collection as it's edited, which Save keeps.
    public var collection: IndicatorCollection {
        IndicatorCollection(name: name, description: description, holds: holds, caseInsensitive: caseInsensitive,
                            entries: rows.map(\.entry))
    }

    /// Is it a collection that isn't saved yet?
    public var isNew: Bool { original == nil }

    /// Does it differ from the collection the sheet opened, byte for byte? A new one always does.
    public var hasChanges: Bool {
        original.map { !collection.isIdentical(to: $0) } ?? true
    }

    /// An entry, by its row's id. Setting one that's gone does nothing.
    ///
    /// - Parameter id: The row's id.
    public subscript(entry id: UUID) -> IndicatorCollection.Entry {
        get { rows.first { $0.id == id }?.entry ?? .init(.literal, "") }
        set { if let index = rows.firstIndex(where: { $0.id == id }) { rows[index].entry = newValue } }
    }

    /// Can another entry be added? A collection has ``IndicatorCollection/Limits/entries`` at most.
    public var canAddEntry: Bool {
        rows.count < IndicatorCollection.Limits.entries.upperBound
    }

    /// Add an empty entry at the end, matched as the last one is, or as it is when there's none.
    ///
    /// - Returns: The new row's id, or `nil` when there are as many as a collection may have.
    @discardableResult
    public mutating func addEntry() -> UUID? {
        guard canAddEntry else { return nil }
        let row = Row(id: UUID(), entry: .init(rows.last?.entry.kind ?? .literal, ""))
        rows.append(row)
        return row.id
    }

    /// Remove an entry. The rows after it keep their ids and values.
    ///
    /// - Parameter id: The row's id.
    public mutating func removeEntry(_ id: UUID) {
        rows.removeAll { $0.id == id }
    }
}
