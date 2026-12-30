//
//  PredicateBuilder+Moving.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/11/26.
//

import AppKit


// MARK: - Rows as a tree
extension PredicateBuilder {
    /// A predicate as the builder's rows show it: a row, or a group of rows and groups. A row is what
    /// ``ComparisonRowTemplate`` shows and a group is what ``CompoundRowTemplate`` shows, so a None group's rows are
    /// an `OR`'s predicates when it holds one. A row is found by its index path. The root is `[]`, and each index
    /// after it is a row's place in its group.
    indirect enum RowTree: Equatable {
        case row(NSPredicate)
        case group(NSCompoundPredicate.LogicalType, [RowTree])

        /// - Parameter predicate: A predicate the builder shows, or the editor's.
        init(_ predicate: NSPredicate) {
            guard let compound = predicate as? NSCompoundPredicate,
                  compound.compoundPredicateType != .not || (try? PredicateBuilderRow(predicate)) == nil else {
                self = .row(predicate)
                return
            }
            self = .group(compound.compoundPredicateType, CompoundRowTemplate.rows(of: compound).map(RowTree.init))
        }

        /// The predicate the editor reads back from these rows. A None group of one is `NOT` of it, and of more is
        /// `NOT` of their `OR`.
        var predicate: NSPredicate {
            switch self {
            case .row(let predicate):
                return predicate
            case .group(let type, let rows):
                let parts = rows.map(\.predicate)
                guard type == .not else { return NSCompoundPredicate(type: type, subpredicates: parts) }
                let inner = parts.count == 1 ? parts[0] : NSCompoundPredicate(orPredicateWithSubpredicates: parts)
                return NSCompoundPredicate(notPredicateWithSubpredicate: inner)
            }
        }

        /// The rows in a group, or none in a row.
        var rows: [RowTree] {
            if case .group(_, let rows) = self { return rows }
            return []
        }

        /// Is it a group, empty or not?
        var isGroup: Bool {
            if case .group = self { return true }
            return false
        }

        /// - Parameter path: A row's index path.
        /// - Returns: The row there, or `nil` when there's none.
        subscript(path: IndexPath) -> RowTree? {
            guard let first = path.first else { return self }
            let rows = self.rows
            return rows.indices.contains(first) ? rows[first][path.dropFirst()] : nil
        }

        /// Remove a row, and each group that leaves empty.
        ///
        /// - Parameter path: The row's index path, which isn't the root.
        /// - Returns: Was there a row there?
        mutating func remove(at path: IndexPath) -> Bool {
            guard case .group(let type, var rows) = self, let first = path.first, rows.indices.contains(first) else {
                return false
            }
            if path.count > 1 {
                guard rows[first].remove(at: path.dropFirst()) else { return false }
                if rows[first].rows.isEmpty { rows.remove(at: first) }
            } else {
                rows.remove(at: first)
            }
            self = .group(type, rows)
            return true
        }

        /// Insert a row in a group.
        ///
        /// - Parameters:
        ///   - row: The row.
        ///   - path: The group's index path, then the row's place in it.
        /// - Returns: Was there a group with that place?
        mutating func insert(_ row: RowTree, at path: IndexPath) -> Bool {
            guard case .group(let type, var rows) = self, let first = path.first else { return false }
            if path.count == 1 {
                guard first <= rows.count else { return false }
                rows.insert(row, at: first)
            } else {
                guard rows.indices.contains(first), rows[first].insert(row, at: path.dropFirst()) else { return false }
            }
            self = .group(type, rows)
            return true
        }
    }
}


// MARK: - Moving a row
extension PredicateBuilder {
    /// Move one row or group of the builder's to another place.
    ///
    /// - Parameters:
    ///   - source: The row's index path. The root can't move.
    ///   - destination: A group's index path, then the place the row goes in it, counted among the group's rows as
    ///     they are before the move. `[2]` is before the root's third row, `[1, 0]` is the first in the root's second.
    ///   - predicate: A predicate the builder shows, read as rows by ``RowTree/init(_:)``.
    /// - Returns: The predicate with the row moved, or `nil` when the move of its rows is refused.
    static func move(from source: IndexPath, to destination: IndexPath, in predicate: NSPredicate) -> NSPredicate? {
        move(from: source, to: destination, in: RowTree(predicate))
    }

    /// Move one row or group of the builder's to another place.
    ///
    /// - Parameters:
    ///   - source: The row's index path. The root can't move.
    ///   - destination: A group's index path, then the place the row goes in it, counted among the group's rows as
    ///     they are before the move.
    ///   - tree: The rows, as the editor shows them (``rowTree(in:)``).
    /// - Returns: The predicate with the row moved, or `nil` when the move changes nothing, or there's no such row
    ///   or group, or the destination is in the row itself, or the builder couldn't show the result. A group the
    ///   move leaves empty is gone. Every other row keeps its place, and each group its type.
    static func move(from source: IndexPath, to destination: IndexPath, in tree: RowTree) -> NSPredicate? {
        guard let place = source.last, let index = destination.last, let row = tree[source],
              let group = tree[destination.dropLast()], group.isGroup, index <= group.rows.count else { return nil }
        let parent = destination.dropLast()
        guard !parent.starts(with: source),
              parent != source.dropLast() || (index != place && index != place + 1) else { return nil }
        /// The row goes in before it's taken out, so a group the move empties is never where it lands.
        var moved = tree
        guard moved.insert(row, at: destination), moved.remove(at: source.shifted(inserting: destination)) else {
            return nil
        }
        let result = moved.predicate
        /// A None group left holding one Any group of one row is `NOT` of an `OR` of one, which no row shows.
        guard refusal(of: result) == nil || refusal(of: tree.predicate) != nil else { return nil }
        return result
    }

    /// Where a row can go in the gap above another, from the deepest place to the shallowest: first in the group
    /// above, then after the row above and after each group it ends.
    ///
    /// - Parameters:
    ///   - gap: The row the gap is above, or the count of rows for the gap after the last.
    ///   - rows: Each row's index path, and whether it's a group, in the editor's order.
    /// - Returns: The destinations, as ``move(from:to:in:)`` takes them. None above the root.
    static func destinations(atGap gap: Int, rows: [(path: IndexPath, isGroup: Bool)]) -> [IndexPath] {
        guard gap > 0, gap <= rows.count else { return [] }
        let above = rows[gap - 1]
        let below = gap < rows.count ? rows[gap].path : nil
        var places = above.isGroup ? [above.path.appending(0)] : []
        for depth in stride(from: above.path.count, through: 1, by: -1) {
            let ancestor = above.path.prefix(depth)
            if let below, below.starts(with: ancestor) { break }
            places.append(ancestor.dropLast().appending(ancestor[depth - 1] + 1))
        }
        return places
    }
}


// MARK: - Editor rows
extension PredicateBuilder {
    /// - Parameters:
    ///   - row: A row of the editor's.
    ///   - editor: An editor with the builder's templates.
    /// - Returns: The row's index path, or `nil` when there's no such row, or the editor has more than one root.
    @MainActor
    static func indexPath(ofRow row: Int, in editor: NSRuleEditor) -> IndexPath? {
        guard (0..<editor.numberOfRows).contains(row) else { return nil }
        let parent = editor.parentRow(forRow: row)
        let siblings = editor.subrowIndexes(forRow: parent)
        guard parent >= 0 else { return siblings.count == 1 ? [] : nil }
        return indexPath(ofRow: parent, in: editor)?.appending(siblings.count(in: 0..<row))
    }

    /// - Parameters:
    ///   - path: A row's index path.
    ///   - editor: An editor with the builder's templates.
    /// - Returns: The row's index in the editor, or `nil` when there's none at that path.
    @MainActor
    static func row(at path: IndexPath, in editor: NSRuleEditor) -> Int? {
        let roots = editor.subrowIndexes(forRow: -1)
        guard roots.count == 1, var row = roots.first else { return nil }
        for index in path {
            let subrows = Array(editor.subrowIndexes(forRow: row))
            guard subrows.indices.contains(index) else { return nil }
            row = subrows[index]
        }
        return row
    }

    /// - Parameter editor: An editor with the builder's templates.
    /// - Returns: Each row's index path, and whether it's a group, in order. Empty when a row has no path.
    @MainActor
    static func rowPaths(in editor: NSRuleEditor) -> [(path: IndexPath, isGroup: Bool)] {
        let rows = (0..<editor.numberOfRows).map { row in
            indexPath(ofRow: row, in: editor).map { ($0, editor.rowType(forRow: row) == .compound) }
        }
        return rows.contains { $0 == nil } ? [] : rows.compactMap { $0 }
    }

    /// The editor's rows as they are. Two shapes of rows can read back as one predicate, such as a None group of
    /// one Any group and a None group of that group's rows, so a move goes by the rows, not by the predicate. The
    /// editor's predicate is split along its rows, as `NSPredicateEditor` gives no predicate for one row.
    ///
    /// - Parameter editor: An editor with the builder's templates, its predicate read from its rows.
    /// - Returns: The rows, or `nil` when the editor has more than one root, or its predicate doesn't split into its
    ///   rows, as with a group that has none.
    @MainActor
    static func rowTree(in editor: NSRuleEditor) -> RowTree? {
        let roots = editor.subrowIndexes(forRow: -1)
        guard roots.count == 1, let root = roots.first, let predicate = editor.objectValue as? NSPredicate,
              let tree = rowTree(ofRow: root, reading: predicate, in: editor), tree.predicate == predicate else {
            return nil
        }
        return tree
    }

    /// - Parameters:
    ///   - row: A row of the editor's.
    ///   - predicate: The part of the editor's predicate the row reads as.
    ///   - editor: An editor with the builder's templates.
    /// - Returns: The row, with its rows if it's a group, or `nil` when the predicate doesn't split into them.
    @MainActor
    private static func rowTree(ofRow row: Int, reading predicate: NSPredicate, in editor: NSRuleEditor) -> RowTree? {
        guard editor.rowType(forRow: row) == .compound else { return .row(predicate) }
        guard let compound = predicate as? NSCompoundPredicate else { return nil }
        let subrows = Array(editor.subrowIndexes(forRow: row))
        var parts = compound.subpredicates.compactMap { $0 as? NSPredicate }
        /// A None group of more than one row is `NOT` of their `OR`, and of one row `NOT` of that row.
        if compound.compoundPredicateType == .not, subrows.count > 1, let or = parts.first as? NSCompoundPredicate,
           or.compoundPredicateType == .or {
            parts = or.subpredicates.compactMap { $0 as? NSPredicate }
        }
        guard parts.count == subrows.count else { return nil }
        let rows = zip(subrows, parts).map { rowTree(ofRow: $0, reading: $1, in: editor) }
        return rows.contains { $0 == nil } ? nil : .group(compound.compoundPredicateType, rows.compactMap { $0 })
    }
}


private extension IndexPath {
    /// - Parameter inserted: The index path a row is inserted at.
    /// - Returns: This path after the insertion: one place later where it's at or after that place in its group.
    func shifted(inserting inserted: IndexPath) -> IndexPath {
        let level = inserted.count - 1
        guard level >= 0, count > level, prefix(level) == inserted.dropLast(), self[level] >= inserted[level] else {
            return self
        }
        var path = self
        path[level] += 1
        return path
    }
}
