//
//  PredicateBuilderEditingTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
import AppKit
@testable import SutroESFramework


// MARK: - Editing in the builder
/// Pins what an edit in a row's controls does: the row changes, the editor's action is sent, and the editor's
/// predicate is the edited one. An operator keeps what it can of the value, and a key's kind picks the operators and
/// the value's control. Through ``PredicateEditorMode``, an edit writes the text, and an edit back puts the text back
/// byte for byte.
@MainActor
final class PredicateBuilderEditingTests: XCTestCase {
    /// Counts the editor's actions, as the field's builder takes them.
    private final class ActionCounter: NSObject {
        var count = 0

        @objc func edited(_ sender: Any?) {
            count += 1
        }
    }

    private let counter = ActionCounter()

    /// - Parameters:
    ///   - text: A predicate of one row.
    ///   - collections: The Mac's collections' names.
    /// - Returns: The editor showing it, sending its actions to ``counter``, and its row's view.
    private func row(_ text: String, collections: [String] = [])
        throws -> (editor: NSPredicateEditor, view: PredicateBuilderRowView) {
        let editor = try builderRoundTrip(text, collections: collections).editor
        editor.target = counter
        editor.action = #selector(ActionCounter.edited(_:))
        return (editor, try XCTUnwrap(PredicateBuilder.rowViews(in: editor).first))
    }

    /// - Parameter editor: An editor whose rows were edited.
    /// - Returns: Its predicate's text, read from the rows again.
    private func text(of editor: NSPredicateEditor) -> String {
        editor.reloadPredicate()
        return PredicateBuilder.text(of: editor.objectValue as? NSPredicate)
    }

    /// - Parameters:
    ///   - control: A text field of the row's.
    ///   - view: The row's view.
    private func typed(in control: NSControl, of view: PredicateBuilderRowView) {
        view.controlTextDidChange(Notification(name: NSControl.textDidChangeNotification, object: control))
    }

    /// Type a whole key in the key chooser, and end the typing.
    ///
    /// - Parameters:
    ///   - key: The key path.
    ///   - view: The row's view.
    private func typeKey(_ key: String, in view: PredicateBuilderRowView) {
        view.keyField.stringValue = key
        typed(in: view.keyField, of: view)
        view.controlTextDidEndEditing(Notification(name: NSControl.textDidEndEditingNotification,
                                                   object: view.keyField))
    }

    /// - Parameters:
    ///   - title: An item of the menu's.
    ///   - menu: A menu of the row's.
    private func pick(_ title: String, in menu: NSPopUpButton) {
        menu.selectItem(withTitle: title)
        menu.sendAction(menu.action, to: menu.target)
    }

    /// Typing a value, picking an operator and turning on `[c]` each change the editor's predicate.
    func testValueOperatorAndOptions() throws {
        let (editor, view) = try row(#"process.executable.path == "/bin/sh""#)
        view.textField.stringValue = "/bin/zsh"
        typed(in: view.textField, of: view)
        XCTAssertEqual(text(of: editor), #"process.executable.path == "/bin/zsh""#)
        pick("contains", in: view.operatorMenu)
        XCTAssertEqual(text(of: editor), #"process.executable.path CONTAINS "/bin/zsh""#)
        pick("Ignore Case [c]", in: view.operatorMenu)
        XCTAssertEqual(view.operatorMenu.titleOfSelectedItem, "contains [c]")
        XCTAssertEqual(text(of: editor), #"process.executable.path CONTAINS[c] "/bin/zsh""#)
        pick("does not end with", in: view.operatorMenu)
        XCTAssertEqual(text(of: editor), #"NOT process.executable.path ENDSWITH[c] "/bin/zsh""#)
        XCTAssertEqual(counter.count, 4)
    }

    /// A set keeps the text as its one member, and a collection starts at the Mac's first.
    func testSetsAndCollections() throws {
        let (editor, view) = try row(#"process.executable.path == "/bin/sh""#, collections: ["launch_folders", "x"])
        pick("is in", in: view.operatorMenu)
        XCTAssertEqual(view.row.value, .set(["/bin/sh"]))
        XCTAssertEqual(text(of: editor), #"process.executable.path IN {"/bin/sh"}"#)
        view.setField.objectValue = ["/bin/sh", ""]
        typed(in: view.setField, of: view)
        XCTAssertEqual(text(of: editor), #"process.executable.path IN {"/bin/sh", ""}"#)
        pick("is in collection", in: view.operatorMenu)
        XCTAssertEqual(text(of: editor), "process.executable.path IN $launch_folders")
        pick("$x", in: view.collectionMenu)
        XCTAssertEqual(text(of: editor), "process.executable.path IN $x")
        pick("is not nil", in: view.operatorMenu)
        XCTAssertEqual(text(of: editor), "process.executable.path != nil")
        let shown = view.subviews.filter { !$0.isHidden }
        XCTAssertTrue(shown.allSatisfy { $0 === view.keyField || $0 === view.operatorMenu })
    }

    /// A key on YES or NO offers only the operators that take one, and a menu of the two. A key no schema knows keeps
    /// the row's kind.
    func testKeyKinds() throws {
        let (editor, view) = try row(#"process.executable.path CONTAINS "sh""#)
        typeKey("event.exec.target.is_adhoc_signed", in: view)
        XCTAssertEqual(view.row.kind, .boolean)
        XCTAssertEqual(view.row.op.title, "is")
        XCTAssertEqual(text(of: editor), "event.exec.target.is_adhoc_signed == YES")
        pick("NO", in: view.booleanMenu)
        XCTAssertEqual(text(of: editor), "event.exec.target.is_adhoc_signed == NO")
        typeKey("process.process_age_ms", in: view)
        XCTAssertEqual(view.row.kind, .number)
        view.textField.stringValue = "250"
        typed(in: view.textField, of: view)
        XCTAssertEqual(text(of: editor), "process.process_age_ms == 250")
        typeKey("someone.own_key", in: view)
        XCTAssertEqual(view.row.kind, .number)
        XCTAssertEqual(text(of: editor), "someone.own_key == 250")
    }

    /// Typing a key letter by letter through the field editor passes through key paths the field completes to, of
    /// other kinds. The row's operator and value are the ones it had when the typing began.
    func testTypingAKeyKeepsTheOperatorAndValue() throws {
        let cases: [(loaded: String, key: String, written: String)] = [
            (#"process.executable.path CONTAINS[c] "sh""#, "process.signing_id",
             #"process.signing_id CONTAINS[c] "sh""#),
            (#"event.openssh_login.source_address BEGINSWITH "10.0.""#, "event.openssh_login.username",
             #"event.openssh_login.username BEGINSWITH "10.0.""#),
        ]
        for (loaded, key, written) in cases {
            let (editor, view) = try row(loaded)
            let window = NSWindow(contentRect: editor.frame, styleMask: [.titled], backing: .buffered, defer: true)
            window.contentView = editor
            XCTAssertTrue(window.makeFirstResponder(view.keyField), loaded)
            let field = try XCTUnwrap(view.keyField.currentEditor() as? NSTextView, loaded)
            field.selectAll(nil)
            for letter in key {
                field.insertText(String(letter), replacementRange: field.selectedRange())
            }
            /// What the field completed past the last letter is still selected, so it's deleted, as a key is typed.
            if field.selectedRange().length > 0 { field.deleteBackward(nil) }
            XCTAssertTrue(window.makeFirstResponder(nil), loaded)
            XCTAssertEqual(view.row.key, key, loaded)
            XCTAssertEqual(text(of: editor), written, loaded)
        }
    }

    /// A key that holds numbers takes only numbers. A value that isn't one isn't written, the field shows it in red,
    /// and the last number comes back when the typing ends. A number key with no number yet writes no text.
    func testNumberKeysTakeNumbers() throws {
        let (editor, view) = try row("process.ppid == 5")
        view.textField.stringValue = "12a"
        typed(in: view.textField, of: view)
        XCTAssertEqual(view.textField.textColor, .systemRed)
        XCTAssertEqual(text(of: editor), "process.ppid == 5")
        view.controlTextDidEndEditing(Notification(name: NSControl.textDidEndEditingNotification,
                                                   object: view.textField))
        XCTAssertEqual(view.textField.stringValue, "5")
        XCTAssertNotEqual(view.textField.textColor, .systemRed)
        view.textField.stringValue = ""
        typed(in: view.textField, of: view)
        XCTAssertEqual(text(of: editor), "")
        pick("is in", in: view.operatorMenu)
        view.setField.objectValue = ["1", "x"]
        typed(in: view.setField, of: view)
        view.setField.objectValue = ["1", "2"]
        typed(in: view.setField, of: view)
        XCTAssertEqual(text(of: editor), "process.ppid IN {1, 2}")

        let (fresh, freshView) = try row(#"process.signing_id == "sh""#)
        typeKey("process.ppid", in: freshView)
        XCTAssertEqual(freshView.row.value, .text(""))
        XCTAssertEqual(text(of: fresh), "")
        freshView.textField.stringValue = "18446744073709551615"
        typed(in: freshView.textField, of: freshView)
        XCTAssertEqual(text(of: fresh), "process.ppid == 18446744073709551615")
        XCTAssertNoThrow(try accepted(text(of: fresh)))
    }

    /// The key chooser lists the key paths that start with what's typed, then the ones that hold it, and picking one
    /// sets the row's key.
    func testKeyChooser() throws {
        let (editor, view) = try row(#"process.executable.path == "/bin/sh""#)
        view.keyField.stringValue = "Is_Adhoc"
        typed(in: view.keyField, of: view)
        XCTAssertFalse(view.keys.matches.isEmpty)
        XCTAssertTrue(view.keys.matches.allSatisfy { $0.lowercased().contains("is_adhoc") })
        view.keyField.selectItem(at: 0)
        XCTAssertEqual(view.row.key, view.keys.matches[0])
        XCTAssertEqual(view.row.kind, .boolean)
        XCTAssertEqual(text(of: editor), "\(view.keys.matches[0]) == YES")
        let typed = KeyPathChoices.matching("process.sign")
        XCTAssertEqual(typed.first, "process.signing_id")
        XCTAssertTrue(typed.allSatisfy { $0.hasPrefix("process.sign") })
        let held = KeyPathChoices.matching("signing_id")
        let firstHolding = try XCTUnwrap(held.firstIndex { !$0.lowercased().hasPrefix("signing_id") })
        XCTAssertTrue(held[..<firstHolding].allSatisfy { $0.hasPrefix("signing_id") })
        XCTAssertEqual(KeyPathChoices.matching(""), KeyPathChoices.all)
        XCTAssertEqual(KeyPathChoices().comboBox(NSComboBox(), completedString: "process.signi"), "process.signing_id")
        XCTAssertTrue(KeyPathChoices.all.contains("lineage.parent.command_line"))
    }

    /// Through the field's mode: an untouched predicate keeps its bytes, an edit writes the editor's text, and an edit
    /// back puts the text it was loaded from back.
    func testEditsAndBytesKept() throws {
        let loaded = #"process.signing_id   BEGINSWITH[c]  'com.apple.'  AND NOT  process.is_platform_binary"#
        var mode = PredicateEditorMode(text: loaded)
        XCTAssertEqual(mode.mode, .builder)
        let editor = builderEditor()
        XCTAssertTrue(PredicateBuilder.show(mode.loaded, in: editor))
        XCTAssertNil(mode.edited(editor.objectValue as? NSPredicate))
        let view = try XCTUnwrap(PredicateBuilder.rowViews(in: editor).first)
        view.textField.stringValue = "com.apple.x"
        typed(in: view.textField, of: view)
        editor.reloadPredicate()
        let written = try XCTUnwrap(mode.edited(editor.objectValue as? NSPredicate))
        XCTAssertEqual(written,
                       #"process.signing_id BEGINSWITH[c] "com.apple.x" AND NOT process.is_platform_binary == YES"#)
        mode.textChanged(written)
        XCTAssertEqual(mode.generation, 1)
        view.textField.stringValue = "com.apple."
        typed(in: view.textField, of: view)
        editor.reloadPredicate()
        XCTAssertEqual(mode.edited(editor.objectValue as? NSPredicate), loaded)
    }
}
