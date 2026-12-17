//
//  KeyPathChoicesEventTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/16/26.
//

import XCTest
import AppKit
@testable import SutroESFramework


// MARK: - The key list with an event picked
/// Pins what the builder's key list and rows do with an event picked in the Event menu: the list holds that event's
/// keys, then the process's, the record's and the ancestors', and no other event's. A row shows its key without
/// `event.<name>.` and writes it whole. With any event, the list holds every key as it always has.
@MainActor
final class KeyPathChoicesEventTests: XCTestCase {
    /// The scope of a list with an event picked.
    private let picked = KeyPathChoices.Scope(event: "exec", onlyEvent: true)

    /// - Parameters:
    ///   - text: A predicate of one row.
    ///   - event: The event picked in the menu, or `nil` for any event.
    /// - Returns: The editor showing it, and its row's view.
    private func row(_ text: String, event: String?) throws
        -> (editor: PredicateBuilderEditor, view: PredicateBuilderRowView) {
        let editor = try XCTUnwrap(builderEditor() as? PredicateBuilderEditor)
        editor.event = event
        XCTAssertTrue(PredicateBuilder.show(try accepted(text), in: editor))
        return (editor, try XCTUnwrap(PredicateBuilder.rowViews(in: editor).first))
    }

    /// - Parameters:
    ///   - key: A key path typed in a row's key chooser.
    ///   - view: The row's view.
    private func type(_ key: String, in view: PredicateBuilderRowView) {
        view.keyField.stringValue = key
        view.controlTextDidChange(Notification(name: NSControl.textDidChangeNotification, object: view.keyField))
    }

    /// With an event picked, the list holds that event's keys, then the process's, the record's and the ancestors',
    /// and leaves out every other event's, which any event lists last.
    func testTheListScopedToAnEvent() {
        let scoped = KeyPathChoices.sections("", scope: picked)
        XCTAssertEqual(scoped.map(\.title), ["Exec event", "Process", "Record", "Ancestors"])
        XCTAssertTrue(scoped[0].choices.allSatisfy { PredicateEvent.owns("exec", $0.path) })
        XCTAssertFalse(scoped.flatMap(\.choices).contains { $0.path.hasPrefix("event.close") })
        XCTAssertTrue(scoped[0].choices.contains { $0.path == "event.exec.target.signing_id" })
        let others = KeyPathChoices.sections("", scope: KeyPathChoices.Scope(event: "exec"))
        XCTAssertEqual(others.map(\.title), ["Exec event", "Process", "Record", "Ancestors", "Other events"])
        XCTAssertEqual(others.flatMap(\.choices).count, KeyPathChoices.all.count)
        let any = KeyPathChoices.sections("", scope: KeyPathChoices.Scope())
        XCTAssertEqual(any.map(\.title), ["Record", "Process", "Ancestors", "Events"])
        XCTAssertEqual(any.flatMap(\.choices).count, KeyPathChoices.all.count)
    }

    /// A key typed without its event's start finds the event's keys first, and typing still finds the rest.
    func testTypingWithoutTheEventsStart() {
        let matches = KeyPathChoices.matching("command_line", event: "exec")
        XCTAssertEqual(matches.first, "event.exec.command_line")
        XCTAssertTrue(matches.contains("lineage.parent.command_line"))
        let sections = KeyPathChoices.sections("target.sign", scope: picked)
        XCTAssertEqual(sections.first?.title, "Exec event")
        XCTAssertTrue(sections[0].choices.contains { $0.path == "event.exec.target.signing_id" })
        XCTAssertEqual(KeyPathChoices.matching("command_line").first, "event.exec.command_line")
        let choices = KeyPathChoices()
        choices.scope = picked
        choices.typed = "process.sign"
        XCTAssertEqual(choices.matches.first, "process.signing_id")
        XCTAssertEqual(choices.shortenedEvent, "exec")
        choices.event = nil
        XCTAssertNil(choices.shortenedEvent)
    }

    /// The gray start of a listed key path still names where it is: an event's keys have none while the list shows
    /// them without it, and the others' are as they were.
    func testThePrefix() {
        XCTAssertEqual(KeyPathChoices.prefix(of: "event.exec.target.signing_id", event: "exec"), "")
        XCTAssertEqual(KeyPathChoices.prefix(of: "event.exec.target.signing_id", event: nil), "event.exec.")
        XCTAssertEqual(KeyPathChoices.prefix(of: "event.close.file_type", event: "exec"), "event.close.")
        XCTAssertEqual(KeyPathChoices.prefix(of: "event.exec", event: "exec"), "event.")
        XCTAssertEqual(KeyPathChoices.prefix(of: "process.ppid", event: "exec"), "process.")
        XCTAssertEqual(KeyPathChoices.prefix(of: "lineage.paths", event: "exec"), "lineage.")
        XCTAssertEqual(KeyPathChoices.prefix(of: "es_event_type", event: "exec"), "")
    }

    /// A row shows its key without the event's start, with the whole key as its help, and writes it whole.
    func testARowShowsTheShortKey() throws {
        let (editor, view) = try row(#"event.exec.target.signing_id == "a" "#, event: "exec")
        XCTAssertEqual(view.keyField.stringValue, "target.signing_id")
        XCTAssertEqual(view.row.key, "event.exec.target.signing_id")
        XCTAssertEqual(view.keyField.toolTip, "event.exec.target.signing_id")
        editor.reloadPredicate()
        XCTAssertEqual(PredicateBuilder.text(of: editor.objectValue as? NSPredicate),
                       #"event.exec.target.signing_id == "a""#)
        let (_, whole) = try row(#"event.exec.target.signing_id == "a" "#, event: nil)
        XCTAssertEqual(whole.keyField.stringValue, "event.exec.target.signing_id")
        let (_, process) = try row(#"process.signing_id == "a""#, event: "exec")
        XCTAssertEqual(process.keyField.stringValue, "process.signing_id")
        let (_, other) = try row(#"event.close.file_type == "a""#, event: "exec")
        XCTAssertEqual(other.keyField.stringValue, "event.close.file_type")
    }

    /// A key typed or picked is the event's, unless it starts at the record or names another event.
    func testTypingAndPickingKeys() throws {
        let (editor, view) = try row(#"process.signing_id == "a""#, event: "exec")
        type("target.team_id", in: view)
        XCTAssertEqual(view.row.key, "event.exec.target.team_id")
        type("process.ppid", in: view)
        XCTAssertEqual(view.row.key, "process.ppid")
        type("event.close.file_type", in: view)
        XCTAssertEqual(view.row.key, "event.close.file_type")
        view.pickKey("event.exec.target.team_id")
        XCTAssertEqual(view.keyField.stringValue, "target.team_id")
        XCTAssertEqual(view.row.key, "event.exec.target.team_id")
        editor.reloadPredicate()
        XCTAssertEqual(PredicateBuilder.text(of: editor.objectValue as? NSPredicate),
                       #"event.exec.target.team_id == "a""#)
    }

    /// A row's key list holds the picked event's keys alone, and shows them without its start. With any event it
    /// scopes to the event the rows name, and lists every other as it always has.
    func testARowsKeyList() throws {
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 600, height: 300), styleMask: [.titled],
                              backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        let (editor, view) = try row(#"event.exec.target.ppid == 1"#, event: "exec")
        window.contentView = editor
        XCTAssertEqual(view.completer.event(), "exec")
        XCTAssertTrue(view.completer.onlyEvent())
        view.completer.show(selecting: nil)
        XCTAssertEqual(view.keys.sections.first?.title, "Exec event")
        XCTAssertFalse(view.keys.matches.contains { $0.hasPrefix("event.close") })
        XCTAssertEqual(view.keyList.shortenedEvent, "exec")
        view.completer.ended()
        editor.event = nil
        XCTAssertEqual(view.completer.event(), "exec")
        XCTAssertFalse(view.completer.onlyEvent())
        view.completer.show(selecting: nil)
        XCTAssertTrue(view.keys.matches.contains { $0.hasPrefix("event.close") })
        XCTAssertNil(view.keyList.shortenedEvent)
        view.completer.ended()
        window.close()
    }
}
