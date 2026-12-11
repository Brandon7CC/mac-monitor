//
//  PredicateBuilderReorderTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/11/26.
//

import XCTest
import AppKit
@testable import SutroESFramework


// MARK: - Reordering rows in the editor
/// Pins how a real `NSPredicateEditor` with the builder's templates moves rows: each row's index path, a handle on
/// every row, Move Up and Move Down for VoiceOver, where the pointer drops a dragged row, and a drop end to end. A
/// move sends the editor's action, as an edit does, and its text reads back as the editor's predicate.
@MainActor
final class PredicateBuilderReorderTests: XCTestCase {
    /// Counts the editor's actions, as the field's builder takes them.
    private final class ActionCounter: NSObject {
        var count = 0

        @objc func edited(_ sender: Any?) {
            count += 1
        }
    }

    private let counter = ActionCounter()

    /// - Parameter shape: Rows written short.
    /// - Returns: An editor showing them, laid out, sending its actions to ``counter``.
    private func editor(_ shape: String) throws -> PredicateBuilderEditor {
        let editor = try XCTUnwrap(builderEditor() as? PredicateBuilderEditor)
        XCTAssertTrue(PredicateBuilder.show(try rows(shape), in: editor), shape)
        editor.target = counter
        editor.action = #selector(ActionCounter.edited(_:))
        editor.layoutSubtreeIfNeeded()
        return editor
    }

    /// - Parameter editor: An editor.
    /// - Returns: Its rows written short, read from the rows again.
    private func shown(_ editor: PredicateBuilderEditor) -> String {
        editor.reloadPredicate()
        return shape(of: editor.objectValue as? NSPredicate)
    }

    /// - Parameters:
    ///   - row: A row.
    ///   - editor: Its editor.
    /// - Returns: The row's handle.
    private func handle(ofRow row: Int, in editor: PredicateBuilderEditor) throws -> PredicateRowHandle {
        try XCTUnwrap(PredicateBuilder.handles(in: editor).first { $0.row == row }, "row \(row)")
    }

    /// - Parameters:
    ///   - rows: How far down from the top, in rows.
    ///   - editor: The editor.
    /// - Returns: The height in the editor's coordinates.
    private func y(_ rows: CGFloat, in editor: PredicateBuilderEditor) -> CGFloat {
        let fromTop = rows * editor.rowHeight
        return editor.isFlipped ? fromTop : editor.bounds.height - fromTop
    }

    /// Each row's index path follows how the editor's rows nest, and each path finds its row again.
    func testRowsAndIndexPaths() throws {
        let editor = try editor("All(a, Any(b, None(c, d)), e)")
        let paths: [IndexPath] = [[], [0], [1], [1, 0], [1, 1], [1, 1, 0], [1, 1, 1], [2]]
        XCTAssertEqual(editor.numberOfRows, paths.count)
        for (row, path) in paths.enumerated() {
            XCTAssertEqual(PredicateBuilder.indexPath(ofRow: row, in: editor), path, "row \(row)")
            XCTAssertEqual(PredicateBuilder.row(at: path, in: editor), row, "\(path)")
        }
        XCTAssertEqual(PredicateBuilder.rowPaths(in: editor).map(\.isGroup),
                       [true, false, true, false, true, false, false, false])
        XCTAssertNil(PredicateBuilder.indexPath(ofRow: paths.count, in: editor))
        XCTAssertNil(PredicateBuilder.row(at: [1, 2], in: editor))
        XCTAssertNil(PredicateBuilder.row(at: [0, 0], in: editor))
        let single = builderEditor()
        XCTAssertTrue(PredicateBuilder.show(try indicatorPredicate(#"process.signing_id == "a""#), in: single))
        XCTAssertEqual(PredicateBuilder.indexPath(ofRow: 0, in: single), [])
        XCTAssertEqual(PredicateBuilder.row(at: [], in: single), 0)
    }

    /// Every row has a handle at its start, in its own row, before the key chooser or the group's menu. The root's
    /// is hidden, as it has nowhere to go, and every handle is hidden while the editor doesn't reorder.
    func testHandles() throws {
        let editor = try editor("All(a, Any(b, !c), None(d))")
        let handles = PredicateBuilder.handles(in: editor)
        XCTAssertEqual(handles.compactMap(\.row).sorted(), Array(0..<editor.numberOfRows))
        XCTAssertEqual(handles.filter(\.isHidden).compactMap(\.row), [0])
        let menus = popUps(in: editor).filter { !($0.superview is PredicateBuilderRowView) }
        for handle in handles {
            let row = try XCTUnwrap(handle.row)
            let middle = handle.convert(NSPoint(x: handle.bounds.midX, y: handle.bounds.midY), to: editor)
            XCTAssertEqual(Int((editor.isFlipped ? middle.y : editor.bounds.height - middle.y) / editor.rowHeight),
                           row)
            XCTAssertEqual(handle.accessibilityLabel(), "Reorder")
            XCTAssertEqual(handle.accessibilityRole(), .handle)
            if let view = handle.superview as? PredicateBuilderRowView {
                XCTAssertGreaterThanOrEqual(view.keyField.frame.minX, handle.frame.maxX)
            } else {
                let menu = try XCTUnwrap(menus.first { abs(editor.convert($0.frame, from: $0.superview).midY
                                                          - middle.y) < editor.rowHeight / 2 }, "row \(row)")
                XCTAssertGreaterThanOrEqual(editor.convert(menu.frame, from: menu.superview).minX,
                                            handle.convert(handle.bounds, to: editor).maxX)
            }
        }
        editor.reorders = false
        XCTAssertTrue(PredicateBuilder.handles(in: editor).allSatisfy(\.isHidden))
        editor.reorders = true
        XCTAssertEqual(PredicateBuilder.handles(in: editor).filter(\.isHidden).count, 1)
        let single = try self.editor("Any(a)")
        XCTAssertEqual(PredicateBuilder.handles(in: single).filter { !$0.isHidden }.count, 1)
    }

    /// - Parameter view: A view.
    /// - Returns: The menus in it.
    private func popUps(in view: NSView) -> [NSPopUpButton] {
        (view as? NSPopUpButton).map { [$0] } ?? view.subviews.flatMap(popUps)
    }

    /// Move Up and Move Down are offered while a row has a row before or after it in its group, and each moves it
    /// one place there, as an edit.
    func testMoveUpAndDown() throws {
        let editor = try editor("All(a, Any(b, c), d)")
        let names = try (0..<editor.numberOfRows).map {
            try handle(ofRow: $0, in: editor).accessibilityCustomActions()?.map(\.name) ?? []
        }
        XCTAssertEqual(names, [[], ["Move Down"], ["Move Up", "Move Down"], ["Move Down"], ["Move Up"], ["Move Up"]])
        let down = try XCTUnwrap(try handle(ofRow: 2, in: editor).accessibilityCustomActions()?.last)
        XCTAssertEqual(down.handler?(), true)
        XCTAssertEqual(shown(editor), "All(a, d, Any(b, c))")
        let up = try XCTUnwrap(try handle(ofRow: 5, in: editor).accessibilityCustomActions()?.first)
        XCTAssertEqual(up.name, "Move Up")
        XCTAssertEqual(up.handler?(), true)
        XCTAssertEqual(shown(editor), "All(a, d, Any(c, b))")
        XCTAssertEqual(counter.count, 2)
        XCTAssertFalse(editor.moveRow(1, by: -1))
        XCTAssertEqual(counter.count, 2)
    }

    /// A move in the editor shows the moved rows, and the text written from them reads back as the editor's
    /// predicate, which the editor shows again row for row.
    func testAMoveReadsBack() throws {
        let editor = try editor("All(a, Any(b, None(c, !d)), e)")
        XCTAssertTrue(editor.moveRow(7, to: [1, 1, 0]))
        XCTAssertEqual(shown(editor), "All(a, Any(b, None(e, c, !d)))")
        let predicate = try XCTUnwrap(editor.objectValue as? NSPredicate)
        let read = try PredicateBuilder.read(PredicateBuilder.text(of: predicate)).get()
        XCTAssertEqual(read, predicate)
        let again = builderEditor()
        XCTAssertTrue(PredicateBuilder.show(read, in: again))
        XCTAssertEqual(again.numberOfRows, editor.numberOfRows)
        XCTAssertEqual(counter.count, 1)
    }

    /// A move goes by the rows the editor shows, which can differ from the rows its predicate shows. A None group
    /// left holding one Any group reads back as None of that group's rows, and a None group left holding one
    /// `contains` row reads back as one `does not contain` row. Rows move in and out of both as they're shown.
    func testAMoveGoesByTheRowsShown() throws {
        let format = { (text: String) in try self.indicatorPredicate(text).predicateFormat }
        let ids = ["a", "b", "d"].map { #"process.signing_id == "\#($0)""# }
        let (a, b, d) = (ids[0], ids[1], ids[2])
        let any = try editor("All(None(Any(a, b), c), d)")
        any.removeRows(at: [try XCTUnwrap(PredicateBuilder.row(at: [0, 1], in: any))], includeSubrows: true)
        any.reloadPredicate()
        XCTAssertEqual(shape(of: any.objectValue as? NSPredicate), "All(None(a, b), d)")
        XCTAssertEqual(PredicateBuilder.rowTree(in: any).map { shape(of: $0) }, "All(None(Any(a, b)), d)")
        XCTAssertTrue(any.drag(ofRow: 2)?.gaps.joined().contains { $0.destination == [2] } ?? false)
        XCTAssertTrue(any.moveRow(try XCTUnwrap(PredicateBuilder.row(at: [0, 0], in: any)), to: [2]))
        XCTAssertEqual((any.objectValue as? NSPredicate)?.predicateFormat, try format("\(d) AND (\(a) OR \(b))"))

        let contains = #"process.signing_id CONTAINS "a""#
        let one = try XCTUnwrap(builderEditor() as? PredicateBuilderEditor)
        XCTAssertTrue(PredicateBuilder.show(try indicatorPredicate("NOT (\(contains) OR \(b)) AND \(d)"), in: one))
        one.removeRows(at: [try XCTUnwrap(PredicateBuilder.row(at: [0, 1], in: one))], includeSubrows: true)
        one.reloadPredicate()
        XCTAssertEqual((one.objectValue as? NSPredicate)?.predicateFormat, try format("NOT \(contains) AND \(d)"))
        XCTAssertEqual(PredicateBuilder.rowTree(in: one).map(\.rows.count), 2)
        XCTAssertTrue(one.moveRow(try XCTUnwrap(PredicateBuilder.row(at: [1], in: one)), to: [0, 1]))
        XCTAssertEqual((one.objectValue as? NSPredicate)?.predicateFormat, try format("NOT (\(contains) OR \(d))"))
        XCTAssertTrue(one.moveRow(try XCTUnwrap(PredicateBuilder.row(at: [0, 0], in: one)), to: [1]))
        XCTAssertEqual((one.objectValue as? NSPredicate)?.predicateFormat, try format("NOT \(d) AND \(contains)"))
    }

    /// A field that can't be changed moves no rows: its handles hide, VoiceOver offers no moves, and a move is
    /// refused.
    func testAnUneditableEditorMovesNothing() throws {
        let editor = try editor("All(a, b, c)")
        editor.isEditable = false
        XCTAssertTrue(PredicateBuilder.handles(in: editor).allSatisfy(\.isHidden))
        XCTAssertNil(try handle(ofRow: 1, in: editor).accessibilityCustomActions())
        XCTAssertFalse(editor.moveRow(1, to: [3]))
        XCTAssertFalse(editor.moveRow(1, by: 1))
        XCTAssertEqual(shown(editor), "All(a, b, c)")
        XCTAssertEqual(counter.count, 0)
        editor.isEditable = true
        XCTAssertEqual(PredicateBuilder.handles(in: editor).filter(\.isHidden).count, 1)
    }

    /// The editor takes its own handles' drags only, and not `NSRuleEditor`'s own row drags, which it doesn't handle.
    func testTheEditorTakesOnlyItsOwnDrags() throws {
        XCTAssertEqual(try editor("All(a, b)").registeredDraggedTypes, [PredicateRowHandle.pasteboardType])
    }

    /// The pointer's height picks a gap, or the middle of a group's row puts the row first in it. In a gap, its left
    /// and right pick the depth among the places the row can go. A place in the row's own group, or its own place,
    /// is none.
    func testWhereTheDropLands() throws {
        let editor = try editor("All(a, Any(b, c), d)")
        let drag = try XCTUnwrap(editor.drag(ofRow: 1))
        func target(_ rows: CGFloat, depth: Int, of drag: PredicateBuilderEditor.Drag) -> IndexPath? {
            let x = drag.indent(ofDepth: depth) + PredicateRowHandle.width / 2
            return editor.target(of: drag, at: NSPoint(x: x, y: y(rows, in: editor)))?.destination
        }
        XCTAssertEqual(target(2.5, depth: 1, of: drag), [1, 0])
        XCTAssertEqual(target(5.1, depth: 2, of: drag), [1, 2])
        XCTAssertEqual(target(5.1, depth: 1, of: drag), [2])
        XCTAssertEqual(target(4.9, depth: 6, of: drag), [1, 2])
        XCTAssertEqual(target(6.4, depth: 1, of: drag), [3])
        XCTAssertNil(target(1.1, depth: 1, of: drag))
        XCTAssertNil(target(2.1, depth: 1, of: drag))
        XCTAssertNil(target(0.1, depth: 0, of: drag))
        XCTAssertGreaterThan(drag.indent(ofDepth: 2), drag.indent(ofDepth: 1))
        let group = try XCTUnwrap(editor.drag(ofRow: 2))
        XCTAssertNil(target(4.1, depth: 2, of: group))
        XCTAssertNil(target(2.5, depth: 1, of: group))
        XCTAssertEqual(target(6.4, depth: 1, of: group), [3])
    }

    /// A drag from the editor's own handle shows the line and moves the row as an edit. The editor is the drag's
    /// source and knows the row. A drag from another editor, or with something else on the pasteboard, or with no
    /// row of the editor's dragged, is refused.
    func testADrop() throws {
        let editor = try editor("All(a, b, c)")
        let point = NSPoint(x: try handle(ofRow: 1, in: editor).convert(NSPoint.zero, to: editor).x + 4,
                            y: y(4.1, in: editor))
        editor.draggedRow = 1
        let info = FakeDraggingInfo(source: editor, at: point, in: editor)
        XCTAssertEqual(editor.draggingEntered(info), .move)
        XCTAssertTrue(editor.dropLine.superview === editor)
        XCTAssertFalse(editor.dropLine.isHidden)
        XCTAssertEqual(editor.dropLine.frame.height, 2)
        XCTAssertEqual(editor.dropLine.frame.midY, editor.top(ofGap: 4), accuracy: 1)
        XCTAssertTrue(editor.prepareForDragOperation(info))
        XCTAssertTrue(editor.performDragOperation(info))
        XCTAssertNil(editor.dropLine.superview)
        XCTAssertEqual(shown(editor), "All(b, c, a)")
        XCTAssertEqual(counter.count, 1)

        let other = try self.editor("All(d, e)")
        other.draggedRow = 1
        let foreign = FakeDraggingInfo(source: other, at: point, in: editor)
        XCTAssertEqual(editor.draggingEntered(foreign), [])
        XCTAssertFalse(editor.prepareForDragOperation(foreign))
        XCTAssertEqual(editor.draggingEntered(FakeDraggingInfo(source: editor, at: point, in: editor, type: .string)),
                       [])
        editor.draggedRow = nil
        XCTAssertEqual(editor.draggingEntered(FakeDraggingInfo(source: editor, at: point, in: editor)), [])
        XCTAssertNil(editor.dropLine.superview)
        XCTAssertEqual(counter.count, 1)
    }
}


// MARK: - A drag in a test
/// What AppKit tells a destination about a drag, for a drag no mouse made: its source, its pasteboard and where the
/// pointer is.
private final class FakeDraggingInfo: NSObject, NSDraggingInfo {
    let draggingSource: Any?
    let draggingPasteboard: NSPasteboard
    let draggingLocation: NSPoint
    let draggingDestinationWindow: NSWindow? = nil
    let draggingSourceOperationMask: NSDragOperation = .move
    let draggedImageLocation = NSPoint.zero
    let draggedImage: NSImage? = nil
    let draggingSequenceNumber = 1
    var draggingFormation: NSDraggingFormation = .none
    var animatesToDestination = false
    var numberOfValidItemsForDrop = 1
    let springLoadingHighlight: NSSpringLoadingHighlight = .none

    /// A drag whose pasteboard holds one string of a type. A failure is recorded if it can't be written.
    ///
    /// - Parameters:
    ///   - source: The drag's source, an editor for a row's drag.
    ///   - point: Where the pointer is, in the editor's coordinates.
    ///   - editor: The editor it's over.
    ///   - type: What's on the pasteboard.
    init(source: NSObject, at point: NSPoint, in editor: NSView,
         type: NSPasteboard.PasteboardType = PredicateRowHandle.pasteboardType) {
        draggingSource = source
        draggingPasteboard = NSPasteboard.withUniqueName()
        draggingPasteboard.declareTypes([type], owner: nil)
        XCTAssertTrue(draggingPasteboard.setString("1", forType: type))
        draggingLocation = editor.convert(point, to: nil)
    }

    deinit {
        draggingPasteboard.releaseGlobally()
    }

    func slideDraggedImage(to screenPoint: NSPoint) {}

    func enumerateDraggingItems(options enumOpts: NSDraggingItemEnumerationOptions = [], for view: NSView?,
                                classes classArray: [AnyClass],
                                searchOptions: [NSPasteboard.ReadingOptionKey: Any] = [:],
                                using block: (NSDraggingItem, Int, UnsafeMutablePointer<ObjCBool>) -> Void) {}

    func resetSpringLoading() {}
}
