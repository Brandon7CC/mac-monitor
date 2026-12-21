//
//  PredicateBuilderEditor+Dropping.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/11/26.
//

import AppKit


// MARK: - Dropping a row
/// Where a dragged row lands. The pointer's height picks the gap between two rows, or, in the middle of a group's
/// row, the place first in that group. In a gap, the pointer's left and right pick the depth, among the places the
/// row can go there (``PredicateBuilder/destinations(atGap:rows:)``): after a group's last row, or after the group.
/// A line at the gap, indented to the depth, shows it. A place in the row itself shows no line, and the drop is
/// refused. Only a row from this editor's own handles drops here, so `NSRuleEditor`'s own row drags aren't taken.
extension PredicateBuilderEditor {
    /// What a drag over the editor knows, read once as it enters.
    struct Drag {
        /// The dragged row.
        let row: Int
        /// The dragged row's index path.
        let source: IndexPath
        /// Each row's index path, and whether it's a group, in order.
        let rows: [(path: IndexPath, isGroup: Bool)]
        /// Where a row's handle starts at each depth the rows have.
        let indents: [Int: CGFloat]
        /// How far each depth is indented from the one before it.
        let step: CGFloat
        /// The places the row can land in each gap, by gap, the last after every row.
        let gaps: [[Target]]
        /// The place first in each group the row can land in, by the group's row.
        let firsts: [Int: Target]
        /// Where the row lands now, or `nil` when it can't land under the pointer.
        var target: Target?

        /// - Parameter depth: A depth, 1 for the root's rows.
        /// - Returns: Where a row's handle starts at that depth, past the deepest row for a group's first row.
        func indent(ofDepth depth: Int) -> CGFloat {
            if let x = indents[depth] { return x }
            let shallower = indents.filter { $0.key < depth }.max { $0.key < $1.key }
            return shallower.map { $0.value + CGFloat(depth - $0.key) * step } ?? 0
        }
    }

    /// A place a dragged row can land.
    struct Target: Equatable {
        /// Where it goes, as ``PredicateBuilder/move(from:to:in:)`` takes it.
        let destination: IndexPath
        /// The row the line is drawn above, or the count of rows for the end.
        let gap: Int
    }

    /// How far a group's rows are indented when no row shows it.
    static let indentStep: CGFloat = 30

    /// Take a drag from one of the editor's own handles and show where it lands.
    ///
    /// - Parameter sender: The drag.
    /// - Returns: Move where the row can land, or nothing.
    public override func draggingEntered(_ sender: NSDraggingInfo) -> NSDragOperation {
        drag = startDrag(sender)
        guard drag != nil else { return [] }
        dropLine.removeFromSuperview()
        addSubview(dropLine)
        return draggingUpdated(sender)
    }

    /// Move the line to where the row lands with the pointer where it is, and scroll near the field's edges.
    ///
    /// - Parameter sender: The drag.
    /// - Returns: Move where the row can land, or nothing.
    public override func draggingUpdated(_ sender: NSDraggingInfo) -> NSDragOperation {
        guard var drag else { return [] }
        let point = convert(sender.draggingLocation, from: nil)
        autoscroll(near: point)
        drag.target = target(of: drag, at: point)
        self.drag = drag
        guard let target = drag.target else {
            dropLine.isHidden = true
            return []
        }
        let x = drag.indent(ofDepth: target.destination.count)
        let y = min(max(top(ofGap: target.gap) - 1, 0), bounds.height - 2)
        dropLine.frame = NSRect(x: x, y: y, width: max(bounds.width - x - 8, 8), height: 2)
        dropLine.isHidden = false
        return .move
    }

    /// The drag left the editor: the line goes.
    ///
    /// - Parameter sender: The drag.
    public override func draggingExited(_ sender: NSDraggingInfo?) {
        endDrop()
    }

    /// - Parameter sender: The drag, dropped.
    /// - Returns: Can the row land where it was dropped?
    public override func prepareForDragOperation(_ sender: NSDraggingInfo) -> Bool {
        drag?.target != nil
    }

    /// Move the row to where it was dropped, as an edit.
    ///
    /// - Parameter sender: The drag, dropped.
    /// - Returns: Did the row move?
    public override func performDragOperation(_ sender: NSDraggingInfo) -> Bool {
        guard let drag, let target = drag.target else { return false }
        endDrop()
        return moveRow(drag.row, to: target.destination)
    }

    /// The drag ended over the editor: the line goes.
    ///
    /// - Parameter sender: The drag.
    public override func draggingEnded(_ sender: NSDraggingInfo) {
        endDrop()
    }

    /// The drag left, dropped or ended: the line goes.
    func endDrop() {
        drag = nil
        dropLine.removeFromSuperview()
    }

    /// - Parameter info: A drag entering the editor.
    /// - Returns: What the drag knows, or `nil` when it isn't a row of this editor's, or rows can't move.
    private func startDrag(_ info: NSDraggingInfo) -> Drag? {
        guard movesRows, info.draggingSource as? PredicateBuilderEditor === self,
              info.draggingPasteboard.types?.contains(PredicateRowHandle.pasteboardType) == true,
              let row = draggedRow else { return nil }
        return drag(ofRow: row)
    }

    /// What a drag of a row knows, with every place it can land worked out once.
    ///
    /// - Parameter row: The dragged row.
    /// - Returns: What a drag of it knows, or `nil` when a row has no index path or the rows can't be read.
    func drag(ofRow row: Int) -> Drag? {
        reloadPredicate()
        let rows = PredicateBuilder.rowPaths(in: self)
        guard rows.count == numberOfRows, let tree = PredicateBuilder.rowTree(in: self),
              let source = PredicateBuilder.indexPath(ofRow: row, in: self) else { return nil }
        var indents: [Int: CGFloat] = [:]
        for handle in PredicateBuilder.handles(in: self) {
            guard let shown = handle.row else { continue }
            let (depth, x) = (rows[shown].path.count, handle.convert(NSPoint.zero, to: self).x)
            indents[depth] = min(indents[depth] ?? x, x)
        }
        let step = indents.compactMap { depth, x in indents[depth + 1].map { $0 - x } }.first ?? Self.indentStep
        let lands = { (place: Target) in PredicateBuilder.move(from: source, to: place.destination, in: tree) != nil }
        let gaps = (0...rows.count).map { gap in
            PredicateBuilder.destinations(atGap: gap, rows: rows).map { Target(destination: $0, gap: gap) }
                .filter(lands)
        }
        let firsts = rows.indices.filter { rows[$0].isGroup }
            .map { Target(destination: rows[$0].path.appending(0), gap: $0 + 1) }.filter(lands)
        return Drag(row: row, source: source, rows: rows, indents: indents, step: step, gaps: gaps,
                    firsts: Dictionary(uniqueKeysWithValues: firsts.map { ($0.gap - 1, $0) }))
    }

    /// - Parameters:
    ///   - drag: The drag.
    ///   - point: The pointer, in the editor's coordinates.
    /// - Returns: Where the row lands with the pointer there, or `nil` when it can't.
    func target(of drag: Drag, at point: NSPoint) -> Target? {
        let position = (isFlipped ? point.y : bounds.height - point.y) / rowHeight
        let row = Int(position.rounded(.down))
        let places: [Target]
        if drag.rows.indices.contains(row), drag.rows[row].isGroup, (0.25...0.75).contains(position - CGFloat(row)) {
            places = drag.firsts[row].map { [$0] } ?? []
        } else {
            places = drag.gaps[min(max(Int(position.rounded()), 0), drag.rows.count)]
        }
        /// The pointer is on the handle it grabbed, so the handle's middle is where it points.
        let x = point.x - PredicateRowHandle.width / 2
        return places.min {
            abs(drag.indent(ofDepth: $0.destination.count) - x) < abs(drag.indent(ofDepth: $1.destination.count) - x)
        }
    }

    /// Scroll the field when the pointer is within half a row of its top or bottom edge.
    ///
    /// - Parameter point: The pointer, in the editor's coordinates.
    private func autoscroll(near point: NSPoint) {
        let visible = visibleRect
        let edge = rowHeight / 2
        guard enclosingScrollView != nil, visible.height < bounds.height,
              point.y < visible.minY + edge || point.y > visible.maxY - edge else { return }
        scrollToVisible(NSRect(x: visible.minX, y: point.y - edge, width: visible.width, height: 2 * edge))
    }
}
