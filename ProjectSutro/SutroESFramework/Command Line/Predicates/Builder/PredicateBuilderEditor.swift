//
//  PredicateBuilderEditor.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/11/26.
//

import AppKit


// MARK: - Editor
/// The builder's `NSPredicateEditor`, whose rows and groups move by their handles (``PredicateRowHandle``). A row is
/// dragged to a gap between rows, at the depth the pointer picks, or into a group. VoiceOver moves it one place among
/// its own. A move loads the moved predicate (``PredicateBuilder/move(from:to:in:)``) and sends the editor's action,
/// as an edit in a row does.
public final class PredicateBuilderEditor: NSPredicateEditor {
    /// What a set row's value picker offers from outside the builder, or `nil` for only what the schema lists.
    public var valueSource: PredicateValueSource?
    /// The event the predicate is about, as `exec`, which the Event menu above the rows picked, or `nil` for any
    /// event or none. Its rows show their keys without `event.<name>.`, and list its keys first
    /// (``PredicateBuilderRowView``).
    public var event: String?
    /// Can rows move? Off in a field that can't be changed, which hides every handle.
    public var reorders = true {
        didSet { if reorders != oldValue { updateHandles() } }
    }
    /// Can the user change the rows? A field that can't be changed has no handles either.
    public override var isEditable: Bool {
        didSet { updateHandles() }
    }
    /// Can rows move now? Only while the editor ``reorders`` and is editable.
    var movesRows: Bool { reorders && isEditable }
    /// The row a drag from one of the editor's handles moves, from when the drag starts until it ends.
    var draggedRow: Int?
    /// What a drag over the editor knows, from when it enters until it ends.
    var drag: Drag?
    /// The line that shows where a dragged row lands, in the editor while a drag is over it.
    let dropLine = PredicateDropLine()

    /// An editor that takes only its own handles' drags. `NSRuleEditor` registers a type of its own for dragging
    /// rows, which the drop methods here don't handle, so it's replaced.
    ///
    /// - Parameter frameRect: The editor's frame.
    public override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        unregisterDraggedTypes()
        registerForDraggedTypes([PredicateRowHandle.pasteboardType])
    }

    required init?(coder: NSCoder) {
        nil
    }

    /// The predicate shown. Each row has new views, so the handles are shown or hidden again.
    public override var objectValue: Any? {
        get { super.objectValue }
        set {
            super.objectValue = newValue
            updateHandles()
        }
    }

    /// Read the predicate from the rows, which may have been added or removed, and show or hide their handles.
    public override func reloadPredicate() {
        super.reloadPredicate()
        updateHandles()
    }

    /// Show the handles of rows that can move: every row but the root, while rows can move (``movesRows``).
    func updateHandles() {
        let moves = movesRows
        for handle in PredicateBuilder.handles(in: self) {
            handle.isHidden = !moves || handle.row.map { parentRow(forRow: $0) < 0 } ?? true
        }
    }

    /// Move a row and report it as an edit: the moved predicate is shown, and the editor's action is sent.
    ///
    /// - Parameters:
    ///   - row: The row.
    ///   - destination: Where it goes, as ``PredicateBuilder/move(from:to:in:)`` takes it.
    /// - Returns: Did it move? Not when rows can't move, the move changes nothing or isn't possible, or the editor
    ///   couldn't show it.
    @discardableResult
    func moveRow(_ row: Int, to destination: IndexPath) -> Bool {
        guard movesRows else { return false }
        reloadPredicate()
        guard let source = PredicateBuilder.indexPath(ofRow: row, in: self),
              let predicate = objectValue as? NSPredicate, let tree = PredicateBuilder.rowTree(in: self),
              let moved = PredicateBuilder.move(from: source, to: destination, in: tree) else { return false }
        guard PredicateBuilder.show(moved, in: self) else {
            _ = PredicateBuilder.show(predicate, in: self)
            return false
        }
        if let action { sendAction(action, to: target) }
        return true
    }

    /// Move a row one place among the rows of its group.
    ///
    /// - Parameters:
    ///   - row: The row.
    ///   - offset: -1 for up, 1 for down.
    /// - Returns: Did it move?
    @discardableResult
    func moveRow(_ row: Int, by offset: Int) -> Bool {
        destination(ofRow: row, by: offset).map { moveRow(row, to: $0) } ?? false
    }

    /// - Parameters:
    ///   - row: A row.
    ///   - offset: -1 for up, 1 for down.
    /// - Returns: Where moving it one place goes, or `nil` when it's first or last in its group, or the root.
    func destination(ofRow row: Int, by offset: Int) -> IndexPath? {
        guard let path = PredicateBuilder.indexPath(ofRow: row, in: self), let place = path.last,
              let group = PredicateBuilder.row(at: path.dropLast(), in: self) else { return nil }
        let target = place + offset
        guard (0..<subrowIndexes(forRow: group).count).contains(target) else { return nil }
        return path.dropLast().appending(offset < 0 ? target : target + 1)
    }

    /// - Parameters:
    ///   - row: A row.
    ///   - x: Where the row's picture starts.
    /// - Returns: The row's rectangle from `x` to the editor's end.
    func frame(ofRow row: Int, from x: CGFloat) -> NSRect {
        let top = top(ofGap: row)
        return NSRect(x: x, y: isFlipped ? top : top - rowHeight, width: max(bounds.width - x, 1), height: rowHeight)
    }

    /// - Parameter rect: A part of the editor.
    /// - Returns: A picture of it as it's drawn now.
    func snapshot(of rect: NSRect) -> NSImage? {
        guard let bitmap = bitmapImageRepForCachingDisplay(in: rect) else { return nil }
        cacheDisplay(in: rect, to: bitmap)
        let image = NSImage(size: rect.size)
        image.addRepresentation(bitmap)
        return image
    }

    /// - Parameter gap: A row, or the count of rows for the end.
    /// - Returns: Where the row's top edge is, in the editor's coordinates.
    func top(ofGap gap: Int) -> CGFloat {
        let fromTop = CGFloat(gap) * rowHeight
        return isFlipped ? fromTop : bounds.height - fromTop
    }
}


// MARK: - Dragging a row
/// The editor is the source of a drag from its handles, so the drag outlives the handle when a drop shows new rows.
extension PredicateBuilderEditor: NSDraggingSource {
    /// Start dragging a row from its handle, with a picture of the row from the handle on.
    ///
    /// - Parameters:
    ///   - row: The row.
    ///   - handle: The row's handle.
    ///   - event: The mouse event that drags it.
    func beginDragging(row: Int, from handle: PredicateRowHandle, with event: NSEvent) {
        guard movesRows, draggedRow == nil else { return }
        let item = NSPasteboardItem()
        item.setString(String(row), forType: PredicateRowHandle.pasteboardType)
        let dragged = NSDraggingItem(pasteboardWriter: item)
        let rect = frame(ofRow: row, from: handle.convert(NSPoint.zero, to: self).x)
        dragged.setDraggingFrame(rect, contents: snapshot(of: rect))
        draggedRow = row
        let session = beginDraggingSession(with: [dragged], event: event, source: self)
        session.animatesToStartingPositionsOnCancelOrFail = true
        session.draggingFormation = .none
    }

    /// A row moves within its editor only.
    ///
    /// - Parameters:
    ///   - session: The drag.
    ///   - context: Whether the pointer is over this application or another.
    /// - Returns: Move within the application, and nothing outside it.
    public func draggingSession(_ session: NSDraggingSession,
                                sourceOperationMaskFor context: NSDraggingContext) -> NSDragOperation {
        context == .withinApplication ? .move : []
    }

    /// Keep the closed hand while the row is dragged.
    ///
    /// - Parameters:
    ///   - session: The drag.
    ///   - screenPoint: Where the pointer is, on the screen.
    public func draggingSession(_ session: NSDraggingSession, movedTo screenPoint: NSPoint) {
        NSCursor.closedHand.set()
    }

    /// The drag is over, dropped or not: no row is dragged, and the line goes.
    ///
    /// - Parameters:
    ///   - session: The drag.
    ///   - screenPoint: Where it ended, on the screen.
    ///   - operation: What the drop did.
    public func draggingSession(_ session: NSDraggingSession, endedAt screenPoint: NSPoint,
                                operation: NSDragOperation) {
        draggedRow = nil
        endDrop()
    }
}


// MARK: - Drop line
/// A 2 point line in the accent color, where a dragged row lands. It takes no clicks.
final class PredicateDropLine: NSView {
    /// Fill the line.
    ///
    /// - Parameter dirtyRect: The part to draw.
    override func draw(_ dirtyRect: NSRect) {
        NSColor.controlAccentColor.setFill()
        NSBezierPath(roundedRect: bounds, xRadius: 1, yRadius: 1).fill()
    }

    /// - Parameter point: A point in the superview's coordinates.
    /// - Returns: `nil`, so a click goes to the row under the line.
    override func hitTest(_ point: NSPoint) -> NSView? {
        nil
    }
}
