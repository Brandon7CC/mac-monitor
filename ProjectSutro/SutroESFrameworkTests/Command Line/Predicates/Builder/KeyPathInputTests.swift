//
//  KeyPathInputTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/10/26.
//

import XCTest
import AppKit
@testable import SutroESFramework


// MARK: - Key path fields
/// Pins the key path field the editor uses outside the builder, with the builder's key list: its event comes first,
/// picking from the list writes the key path, and typing narrows the list. Also the list itself: its width stays as
/// it opened while it shows, its selection is drawn in the accent color, what a key path holds stays clear of the
/// scroller, and it opens with the selected key path a third of the way down. And the builder's rows beside each other
/// line up their operators.
@MainActor
final class KeyPathInputTests: XCTestCase {
    /// - Parameter view: A view to put in a window.
    /// - Returns: The window, which holds the view.
    private func window(holding view: NSView) -> NSWindow {
        _ = NSApplication.shared
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 600, height: 300), styleMask: [.titled],
                              backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        view.frame = NSRect(x: 20, y: 200, width: 300, height: 24)
        window.contentView?.addSubview(view)
        return window
    }

    /// A predicate's text names its event as its parsed predicate does, and a text that doesn't parse names none.
    func testThePredicateTextsEvent() {
        XCTAssertEqual(KeyPathChoices.event(inText: "event.exec != nil AND process.ppid == 1"), "exec")
        XCTAssertEqual(KeyPathChoices.event(inText: #"es_event_type == "ES_EVENT_TYPE_NOTIFY_OPEN""#), "open")
        XCTAssertNil(KeyPathChoices.event(inText: ""))
        XCTAssertNil(KeyPathChoices.event(inText: "event.exec != "))
        XCTAssertNil(KeyPathChoices.event(inText: #"process.signing_id == "unclosed"#))
    }

    /// Down Arrow shows the list with the field's key path selected and its event's key paths first, Down moves, and
    /// Return picks, which the field shows and says. Typing says each change and narrows the list.
    func testPickingFromTheList() throws {
        let input = KeyPathInput(label: "Key path")
        input.event = "exec"
        var said: [String] = []
        input.changed = { said.append($0) }
        var ended = 0
        input.endedEditing = { ended += 1 }
        input.text = "event.exec.target.ppid"
        XCTAssertEqual(input.view.placeholderString, "Key path")
        let window = window(holding: input.view)
        XCTAssertTrue(window.makeFirstResponder(input.view))
        let editor = try XCTUnwrap(input.view.currentEditor() as? NSTextView)
        XCTAssertTrue(input.control(input.view, textView: editor, doCommandBy: #selector(NSResponder.moveDown(_:))))
        XCTAssertTrue(input.control(input.view, textView: editor, doCommandBy: #selector(NSResponder.moveDown(_:))))
        XCTAssertTrue(input.control(input.view, textView: editor,
                                    doCommandBy: #selector(NSResponder.insertNewline(_:))))
        let choices = KeyPathChoices()
        choices.event = "exec"
        let next = try XCTUnwrap(choices.matches.firstIndex(of: "event.exec.target.ppid")).advanced(by: 1)
        XCTAssertEqual(said, [choices.matches[next]])
        XCTAssertEqual(input.text, choices.matches[next])
        XCTAssertFalse(input.control(input.view, textView: editor,
                                     doCommandBy: #selector(NSResponder.insertNewline(_:))))

        input.view.stringValue = "process.sign"
        input.controlTextDidChange(Notification(name: NSControl.textDidChangeNotification, object: input.view))
        XCTAssertEqual(said.last, "process.sign")
        input.controlTextDidEndEditing(Notification(name: NSControl.textDidEndEditingNotification,
                                                    object: input.view))
        XCTAssertEqual(ended, 1)
        window.close()
    }

    /// The list keeps the width it opened at while it shows, as narrower lists replace its lines, and opens afresh
    /// after it closes. Its rows draw the selection as if key, and what a key path holds keeps clear of the scroller.
    func testTheListsWidthSelectionAndScroller() throws {
        let field = NSTextField()
        let window = window(holding: field)
        let list = KeyPathList()
        let all = KeyPathChoices.sections("", event: nil)
        list.show(all, below: field, selecting: nil)
        let opened = try XCTUnwrap(list.shownWidth)
        list.show(KeyPathChoices.sections("process.ppid", event: nil), below: field, selecting: nil)
        XCTAssertEqual(list.shownWidth, opened)
        list.hide()
        XCTAssertNil(list.shownWidth)
        list.show(KeyPathChoices.sections("process.ppid", event: nil), below: field, selecting: nil)
        XCTAssertLessThan(try XCTUnwrap(list.shownWidth), opened)

        let table = NSTableView()
        XCTAssertEqual(list.tableView(table, rowViewForRow: 0)?.isEmphasized, true)
        let kind = NSTableColumn(identifier: .init("kind"))
        let cell = try XCTUnwrap(list.tableView(table, viewFor: kind, row: 1))
        let label = try XCTUnwrap(cell.subviews.first as? NSTextField)
        XCTAssertEqual(cell.frame.width - label.frame.maxX, KeyPathList.scrollerInset)
        list.hide()
        window.close()
    }

    /// An empty key field opens the list on its first key path, not on the section title above it.
    func testAnEmptyKeyOpensOnTheFirstKeyPath() throws {
        let field = NSTextField()
        let window = window(holding: field)
        let list = KeyPathList()
        list.show(KeyPathChoices.sections("", event: "exec"), below: field, selecting: "")
        let first = try XCTUnwrap(list.lines.firstIndex { $0.choice != nil })
        XCTAssertNil(list.lines[0].choice)
        XCTAssertEqual(list.table.selectedRow, first)
        list.hide()
        window.close()
    }

    /// Section titles scroll with the lines, so none covers a key path. A key path's start is gray, and a key whose
    /// values the value picker lists says how many in place of what it holds.
    func testTitlesGrayStartsAndValuesTags() throws {
        let field = NSTextField()
        let window = window(holding: field)
        let list = KeyPathList()
        list.show(KeyPathChoices.sections("process.codesigning_flag_names", event: nil), below: field, selecting: nil)
        XCTAssertFalse(list.table.floatsGroupRows)
        let row = try XCTUnwrap(list.lines.firstIndex { $0.choice?.path == "process.codesigning_flag_names" })
        let table = NSTableView()
        let kind = try XCTUnwrap(list.tableView(table, viewFor: NSTableColumn(identifier: .init("kind")), row: row))
        XCTAssertEqual((kind.subviews.first as? ValuesTag)?.text, "28 values")
        let line = try XCTUnwrap(list.tableView(table, viewFor: NSTableColumn(identifier: .init("path")), row: row)
                                    as? KeyPathLineView)
        let text = try XCTUnwrap(line.textField?.attributedStringValue)
        XCTAssertEqual(text.string, "process.codesigning_flag_names")
        XCTAssertEqual(text.attribute(.foregroundColor, at: 0, effectiveRange: nil) as? NSColor, .secondaryLabelColor)
        XCTAssertEqual(text.attribute(.foregroundColor, at: 8, effectiveRange: nil) as? NSColor, .labelColor)
        list.hide()
        window.close()
    }

    /// Opening on a key path far down the list puts it about a third of the way down, with the lines before it.
    func testTheListOpensWithContext() throws {
        let field = NSTextField()
        let window = window(holding: field)
        let list = KeyPathList()
        let sections = KeyPathChoices.sections("", event: nil)
        let path = try XCTUnwrap(sections.last?.choices.dropLast(40).last?.path)
        list.show(sections, below: field, selecting: path)
        let table = try XCTUnwrap(window.childWindows?.first?.contentView.flatMap(Self.table(in:)))
        let visible = table.rows(in: table.visibleRect)
        XCTAssertEqual(table.selectedRow, visible.location + 4, "\(visible)")
        list.hide()
        window.close()
    }

    /// - Parameter view: A view.
    /// - Returns: The table in it, at any depth.
    private static func table(in view: NSView) -> NSTableView? {
        (view as? NSTableView) ?? view.subviews.lazy.compactMap(table(in:)).first
    }

    /// Rows at the same depth line up their operators, each key chooser as wide as the widest key path among them.
    func testSiblingRowsLineUp() throws {
        let editor = try builderRoundTrip(#"process.ppid == 1 AND event.exec.target.executable.path == "a" "#
                                          + "AND process.signing_id == \"b\"").editor
        editor.layoutSubtreeIfNeeded()
        PredicateBuilder.alignKeys(in: editor)
        let rows = PredicateBuilder.rowViews(in: editor)
        XCTAssertEqual(rows.count, 3)
        let operators = Set(rows.map { $0.operatorMenu.convert(NSPoint.zero, to: editor).x.rounded() })
        XCTAssertEqual(operators.count, 1, "\(operators)")
        XCTAssertEqual(rows.map(\.sharedKeyWidth), Array(repeating: rows.map(\.wantedKeyWidth).max(), count: 3))
    }
}
