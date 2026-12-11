//
//  PredicateRowHandle.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/11/26.
//

import AppKit


// MARK: - Row handle
/// The grip at the start of each row of the builder, which drags the row to another place. A row's handle is one of
/// its own views, so it moves, animates and goes away with the row as `NSRuleEditor` lays rows out and reuses them. A
/// comparison row's is in its ``PredicateBuilderRowView``, and a group's is its first view, before its menu. VoiceOver
/// moves a row one place among its own with Move Up and Move Down. The editor hides the handles while its rows can't
/// move (``PredicateBuilderEditor/movesRows``), and the root's, which has nowhere to go. The editor is the drag's
/// source, as a drop shows new rows with new handles while the drag is still under way.
final class PredicateRowHandle: NSView {
    /// How wide the handle is.
    static let width: CGFloat = 14
    /// What a drag of a row puts on the pasteboard, which only the editor it came from takes.
    static let pasteboardType = NSPasteboard.PasteboardType("com.swiftlydetecting.predicate-row")
    private let glyph = NSImageView()

    /// A handle as wide as ``width`` and as tall as a row's controls, labeled Reorder for VoiceOver.
    init() {
        super.init(frame: NSRect(x: 0, y: 0, width: Self.width, height: PredicateBuilderRowView.height))
        glyph.image = NSImage(systemSymbolName: "line.3.horizontal", accessibilityDescription: nil)?
            .withSymbolConfiguration(NSImage.SymbolConfiguration(pointSize: 10, weight: .regular))
        glyph.contentTintColor = .secondaryLabelColor
        glyph.imageScaling = .scaleNone
        glyph.frame = bounds
        glyph.autoresizingMask = [.width, .height]
        glyph.setAccessibilityElement(false)
        addSubview(glyph)
        setAccessibilityElement(true)
        setAccessibilityRole(.handle)
        setAccessibilityLabel("Reorder")
    }

    required init?(coder: NSCoder) {
        nil
    }

    /// The editor the row is in, or `nil` before it's in one.
    var editor: PredicateBuilderEditor? {
        var view = superview
        while let current = view, !(current is NSRuleEditor) { view = current.superview }
        return view as? PredicateBuilderEditor
    }

    /// The row the handle is in, or `nil` when it isn't in one of the editor's rows.
    var row: Int? {
        guard let editor else { return nil }
        /// A comparison row's view is the row's own view, and the handle is in it.
        let row = editor.row(forDisplayValue: superview as? PredicateBuilderRowView ?? self)
        return (0..<editor.numberOfRows).contains(row) ? row : nil
    }

    /// The glyph takes no clicks of its own, so the whole handle drags.
    ///
    /// - Parameter point: A point in the superview's coordinates.
    /// - Returns: The handle while it shows and the point is in it, or `nil`.
    override func hitTest(_ point: NSPoint) -> NSView? {
        !isHidden && frame.contains(point) ? self : nil
    }

    /// An open hand over the handle.
    override func resetCursorRects() {
        addCursorRect(bounds, cursor: .openHand)
    }

    /// Close the hand on a click.
    ///
    /// - Parameter event: The click.
    override func mouseDown(with event: NSEvent) {
        NSCursor.closedHand.set()
    }

    /// Open the hand when the click ends without a drag.
    ///
    /// - Parameter event: The click's end.
    override func mouseUp(with event: NSEvent) {
        NSCursor.openHand.set()
    }

    /// Start dragging the row on the first move after the click.
    ///
    /// - Parameter event: The drag's mouse event.
    override func mouseDragged(with event: NSEvent) {
        guard let editor, let row else { return }
        editor.beginDragging(row: row, from: self, with: event)
    }

    /// Move Up and Move Down, each while the row has a row before or after it in its group and rows can move.
    ///
    /// - Returns: The actions, or `nil` when the handle isn't in a row of an editor whose rows can move.
    override func accessibilityCustomActions() -> [NSAccessibilityCustomAction]? {
        guard let editor, editor.movesRows, let row else { return nil }
        return [("Move Up", -1), ("Move Down", 1)].filter { editor.destination(ofRow: row, by: $0.1) != nil }
            .map { name, offset in
                NSAccessibilityCustomAction(name: name) { [weak self] in
                    guard let editor = self?.editor, let row = self?.row else { return false }
                    return editor.moveRow(row, by: offset)
                }
            }
    }
}


// MARK: - Finding handles
extension PredicateBuilder {
    /// - Parameter view: An editor, or a view in one.
    /// - Returns: The rows' handles in it.
    @MainActor
    static func handles(in view: NSView) -> [PredicateRowHandle] {
        (view as? PredicateRowHandle).map { [$0] } ?? view.subviews.flatMap(handles)
    }
}
