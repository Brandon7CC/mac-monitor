//
//  ValuePickerRowTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/15/26.
//

import XCTest
import AppKit
@testable import SutroESFramework


/// The value picker in a set row: what opens it, and what a pick writes to the editor's predicate.
@MainActor
final class ValuePickerRowTests: XCTestCase {
    /// - Parameters:
    ///   - text: A predicate of one set row.
    ///   - collections: The Mac's collections' names.
    /// - Returns: The editor showing it in a window, and its row's view.
    private func row(_ text: String, collections: [String] = [])
        throws -> (editor: NSPredicateEditor, view: PredicateBuilderRowView) {
        let editor = try builderRoundTrip(text, collections: collections).editor
        let window = NSWindow(contentRect: editor.frame, styleMask: [.titled], backing: .buffered, defer: true)
        window.contentView = editor
        addTeardownBlock { window.contentView = nil }
        return (editor, try XCTUnwrap(PredicateBuilder.rowViews(in: editor).first))
    }

    /// - Parameter editor: An editor whose rows were edited.
    /// - Returns: Its predicate's text, read from the rows again.
    private func text(of editor: NSPredicateEditor) -> String {
        editor.reloadPredicate()
        return PredicateBuilder.text(of: editor.objectValue as? NSPredicate)
    }

    /// - Parameter view: A row whose picker shows.
    /// - Returns: The picker.
    private func picker(of view: PredicateBuilderRowView) throws -> ValuePicker {
        try XCTUnwrap(view.valuePopover?.contentViewController as? ValuePicker)
    }

    /// The chevron opens the picker on the set's values, and each pick is written as it's made.
    func testPicksAreWritten() throws {
        let (editor, view) = try row(#"process.codesigning_type IN {"ADHOC"}"#)
        view.setField.clickChevron()
        let picker = try picker(of: view)
        XCTAssertEqual(picker.model.members, ["ADHOC"])
        view.pickMembers(["ADHOC", "UNSIGNED"])
        XCTAssertEqual(text(of: editor), #"process.codesigning_type IN {"ADHOC", "UNSIGNED"}"#)
        XCTAssertEqual(view.setField.objectValue as? [String], ["ADHOC", "UNSIGNED"])
        view.pickMembers([])
        XCTAssertEqual(view.row.value, .set([]))
    }

    /// A search that finds nothing says so over the list, with room to show, not inside the scroll view, which lays
    /// out its own subviews.
    func testTheEmptyNoteShowsOverTheList() throws {
        let (_, view) = try row(#"process.executable.path IN {"/bin/sh"}"#)
        view.setField.clickChevron()
        let picker = try picker(of: view)
        XCTAssertTrue(picker.emptyNote.isHidden)
        picker.searchField.stringValue = "zzq"
        picker.controlTextDidChange(Notification(name: NSControl.textDidChangeNotification))
        picker.view.layoutSubtreeIfNeeded()
        XCTAssertFalse(picker.emptyNote.isHidden)
        XCTAssertEqual(picker.emptyNote.stringValue, "Nothing matches. Press Return to add it.")
        XCTAssertTrue(picker.emptyNote.superview === picker.view)
        XCTAssertTrue(picker.view.subviews.last === picker.emptyNote)
        XCTAssertGreaterThan(picker.emptyNote.frame.width, 100)
    }

    /// A collection takes the set's place, and `NOT IN` stays `NOT IN`.
    func testACollectionTakesTheSetsPlace() throws {
        for (loaded, written) in [(#"process.executable.path IN {"/bin/sh"}"#, "process.executable.path IN $x"),
                                  (#"NOT process.executable.path IN {"/bin/sh"}"#,
                                   "NOT process.executable.path IN $x")] {
            let (editor, view) = try row(loaded, collections: ["launch_folders", "x"])
            view.pickCollection("x")
            XCTAssertEqual(text(of: editor), written, loaded)
        }
    }

    /// Down Arrow in the set's values opens the picker, and a builder that can't be changed doesn't.
    func testDownArrowOpensItUnlessReadOnly() throws {
        let (editor, view) = try row(#"process.signing_id IN {"com.apple.curl"}"#)
        let handled = view.control(view.setField, textView: NSTextView(),
                                   doCommandBy: #selector(NSResponder.moveDown(_:)))
        XCTAssertTrue(handled)
        let opened = expectation(description: "opened")
        DispatchQueue.main.async { opened.fulfill() }
        wait(for: [opened], timeout: 1)
        XCTAssertNotNil(view.valuePopover)
        view.valuePopover?.close()
        view.valuePopover = nil
        editor.isEditable = false
        view.showValuePicker()
        XCTAssertNil(view.valuePopover)
        editor.isEditable = true
        (editor as? PredicateBuilderEditor)?.reorders = false
        view.showValuePicker()
        XCTAssertNil(view.valuePopover, "a field that can't be changed")
    }

    /// Typing in another field, such as the indicator's name, isn't ended by the picker opening.
    func testOpeningLeavesOtherTypingAlone() throws {
        let (editor, view) = try row(#"process.signing_id IN {"com.apple.curl"}"#)
        let name = NSTextField(frame: NSRect(x: 0, y: 0, width: 100, height: 22))
        editor.addSubview(name)
        let window = try XCTUnwrap(editor.window)
        XCTAssertTrue(window.makeFirstResponder(name))
        view.setField.clickChevron()
        XCTAssertNotNil(view.valuePopover)
        XCTAssertNotNil(name.currentEditor(), "the name's typing ended")
    }

    /// Typing in the set ends as the picker opens, so its last token is read, and the set has the focus again once
    /// the picker closes.
    func testTheSetHasTheFocusBackOnceThePickerCloses() throws {
        let (editor, view) = try row(#"process.signing_id IN {"com.apple.curl"}"#)
        let window = try XCTUnwrap(editor.window)
        XCTAssertTrue(window.makeFirstResponder(view.setField))
        view.showValuePicker()
        XCTAssertNil(view.setField.currentEditor())
        view.popoverDidClose(Notification(name: NSPopover.didCloseNotification))
        XCTAssertNotNil(view.setField.currentEditor())
    }


    /// A key in a row that isn't a set makes no set field, which only a set's value makes.
    func testAKeyInAnotherRowMakesNoSetField() throws {
        let (_, view) = try row(#"process.signing_id == "com.apple.curl""#)
        _ = view.control(view.keyField, textView: NSTextView(), doCommandBy: #selector(NSResponder.moveDown(_:)))
        XCTAssertFalse(view.subviews.contains { $0 is SetValueField })
    }

    /// The In this set section counts the set as it is after each pick.
    func testTheSetsCountFollowsPicks() throws {
        let picker = ValuePicker(model: ValuePickerModel(keyPath: "process.signing_id", members: ["a", "b"]),
                                 collections: [], seen: nil)
        let window = NSWindow(contentViewController: picker)
        addTeardownBlock { window.contentViewController = nil }
        window.layoutIfNeeded()
        picker.outline.layoutSubtreeIfNeeded()
        let section = { picker.outline.view(atColumn: 0, row: 0, makeIfNecessary: false) as? SectionLineView }
        XCTAssertEqual(section()?.count.stringValue, "2")
        picker.toggle(picker.items[1])
        XCTAssertEqual(section()?.count.stringValue, "1")
        XCTAssertEqual(picker.status.stringValue, "1 in this set")
    }

    /// A click on the chevron reaches it, not the token field under it, as the set is typed in too, and when a view
    /// AppKit adds lies above it.
    func testTheChevronTakesItsClick() throws {
        let (editor, view) = try row(#"process.signing_id IN {"com.apple.curl"}"#)
        editor.window?.contentView?.layoutSubtreeIfNeeded()
        let field = view.setField
        let center = NSPoint(x: field.bounds.maxX - 2 - KeyPathField.chevronWidth / 2, y: field.bounds.midY)
        let hit = field.hitTest(field.convert(center, to: field.superview))
        XCTAssertTrue(hit is NSButton, String(describing: hit))
        let text = field.hitTest(field.convert(NSPoint(x: 10, y: field.bounds.midY), to: field.superview))
        XCTAssertFalse(text is NSButton)
        XCTAssertTrue(try XCTUnwrap(editor.window).makeFirstResponder(field))
        let editing = field.hitTest(field.convert(center, to: field.superview))
        XCTAssertTrue(editing is NSButton, "the typing covers the chevron: \(String(describing: editing))")
        XCTAssertTrue(field.subviews.last is NSButton, "the typing is drawn over it")
        XCTAssertTrue(field.clipsToBounds, "tokens are drawn past the field's end")
        field.addSubview(NSTextField(frame: field.bounds), positioned: .above, relativeTo: nil)
        XCTAssertTrue(field.hitTest(field.convert(center, to: field.superview)) is NSButton, "a view above it")
    }

    /// A number key's picker takes only numbers.
    func testANumberKeysPickerTakesNumbers() throws {
        let (_, view) = try row("process.pid IN {1}")
        view.showValuePicker()
        XCTAssertTrue(try picker(of: view).model.takesNumbersOnly)
    }
}
