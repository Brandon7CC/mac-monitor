//
//  PredicateEditorModeEventTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/16/26.
//

import XCTest
import AppKit
@testable import SutroESFramework


// MARK: - The Event menu
/// Pins what the Event menu says as a predicate opens, as it's edited, and as it's picked: the builder shows a
/// predicate's rows without its event, a predicate that opens is written back byte for byte until it's edited, and the
/// text written after an edit is the event's test and the rows.
@MainActor
final class PredicateEditorModeEventTests: XCTestCase {
    /// Written as no editor writes it: extra spaces and single quotes.
    private static let loaded = #"event.exec  !=  nil AND process.ppid  ==  1 AND event.exec.target.signing_id == 'a'"#

    /// The rows the builder shows for a mode, read back from a real editor.
    ///
    /// - Parameter mode: A mode in the builder.
    /// - Returns: The editor, showing its rows with its event, and the predicate it reads back.
    private func shown(_ mode: PredicateEditorMode) throws -> (editor: PredicateBuilderEditor, rows: NSPredicate?) {
        let editor = try XCTUnwrap(builderEditor() as? PredicateBuilderEditor)
        editor.event = mode.event
        XCTAssertTrue(PredicateBuilder.show(mode.loaded, in: editor))
        editor.reloadPredicate()
        return (editor, editor.objectValue as? NSPredicate)
    }

    /// A predicate that names its event opens with it picked and its rows without it. The text stays as it was
    /// until something changes.
    func testOpeningWithAnEvent() throws {
        var mode = PredicateEditorMode(text: Self.loaded)
        XCTAssertEqual(mode.mode, .builder)
        XCTAssertEqual(mode.eventChoice, .event("exec"))
        XCTAssertEqual(mode.event, "exec")
        XCTAssertEqual(mode.loaded, try indicatorPredicate("process.ppid == 1 AND event.exec.target.signing_id == 'a'"))
        let (_, rows) = try shown(mode)
        XCTAssertNil(mode.edited(rows))
    }

    /// Every shipped and default predicate opens without being rewritten: the builder's rows, as the editor reads them
    /// back, change no text, and the event and rows join to the predicate the text parses to.
    func testShippedPredicatesAreNotRewrittenOnOpening() throws {
        var opened = 0, named = 0
        for predicate in try shippedPredicates() {
            guard case .success(let parsed) = PredicateBuilder.read(predicate.text) else { continue }
            var mode = PredicateEditorMode(text: predicate.text)
            XCTAssertEqual(mode.mode, .builder, predicate.name)
            let (_, rows) = try shown(mode)
            XCTAssertNil(mode.edited(rows), predicate.name)
            XCTAssertEqual(PredicateEvent.joined(mode.event, mode.loaded), parsed, predicate.name)
            opened += 1
            named += mode.event == nil ? 0 : 1
        }
        XCTAssertGreaterThan(opened, 20)
        XCTAssertGreaterThan(named, opened / 2)
    }

    /// A predicate that names no event, or several, or an `es_event_type`, says Any event with its rows as they are.
    func testOpeningWithoutAnEvent() throws {
        for text in ["process.ppid == 1", "event.exec != nil OR event.close != nil",
                     #"es_event_type == "ES_EVENT_TYPE_NOTIFY_EXEC" AND process.ppid == 1"#,
                     "event.exec != nil AND event.close.modified == YES"] {
            let mode = PredicateEditorMode(text: text)
            XCTAssertEqual(mode.eventChoice, .any, text)
            XCTAssertNil(mode.event, text)
            XCTAssertEqual(mode.loaded, try indicatorPredicate(text), text)
        }
    }

    /// A new predicate has no event until one is picked, and the one blank row writes nothing.
    func testANewPredicateChoosesAnEvent() throws {
        var mode = PredicateEditorMode(text: "")
        XCTAssertEqual(mode.mode, .builder)
        XCTAssertEqual(mode.eventChoice, .unchosen)
        XCTAssertNil(mode.edited(PredicateBuilderRow.blank.predicate))
        XCTAssertEqual(mode.choose(.event("exec"), rows: nil), "event.exec != nil")
        XCTAssertEqual(mode.generation, 2)
        XCTAssertEqual(mode.event, "exec")
        XCTAssertNil(mode.loaded)
        XCTAssertNil(mode.edited(PredicateBuilderRow.blank.predicate))
        let rows = try indicatorPredicate("process.ppid == 1")
        XCTAssertEqual(mode.edited(rows), "event.exec != nil AND process.ppid == 1")
        XCTAssertEqual(mode.edited(try indicatorPredicate("process.ppid == 1 OR process.ppid == 2")),
                       "event.exec != nil AND (process.ppid == 1 OR process.ppid == 2)")
        XCTAssertEqual(mode.edited(nil), "event.exec != nil")
    }

    /// Any event writes the rows alone, with no event's test, and an empty one writes nothing and keeps saying Any
    /// event, through a switch to the text and back.
    func testAnyEvent() throws {
        var mode = PredicateEditorMode(text: "")
        XCTAssertEqual(mode.choose(.any, rows: nil), "")
        XCTAssertEqual(mode.eventChoice, .any)
        XCTAssertEqual(mode.edited(try indicatorPredicate("process.ppid == 1")), "process.ppid == 1")
        XCTAssertEqual(mode.edited(nil), "")
        mode.select(.text, text: "")
        mode.select(.builder, text: "")
        XCTAssertEqual(mode.mode, .builder)
        XCTAssertEqual(mode.eventChoice, .any)
    }

    /// Changing the event writes the new test and loads the rows again, and changing it back writes the text it was
    /// loaded from, byte for byte.
    func testChangingTheEventAndBack() throws {
        var mode = PredicateEditorMode(text: Self.loaded)
        let rows = try XCTUnwrap(mode.loaded)
        let any = mode.choose(.any, rows: rows)
        XCTAssertEqual(any, "process.ppid == 1 AND event.exec.target.signing_id == \"a\"")
        XCTAssertEqual(mode.generation, 2)
        XCTAssertEqual(mode.choose(.event("exec"), rows: rows), Self.loaded)
        let close = mode.choose(.event("close"), rows: try indicatorPredicate("process.ppid == 1"))
        XCTAssertEqual(close, "event.close != nil AND process.ppid == 1")
        XCTAssertEqual(mode.generation, 4)
        mode.textChanged(close)
        XCTAssertEqual(mode.generation, 4)
        XCTAssertEqual(mode.choose(.event("exec"), rows: rows), Self.loaded)
    }

    /// An edit in the builder writes the event and the rows, and an edit back writes the text it was loaded from.
    func testEditsInTheBuilder() throws {
        var mode = PredicateEditorMode(text: Self.loaded)
        let (editor, _) = try shown(mode)
        let view = try XCTUnwrap(PredicateBuilder.rowViews(in: editor).first)
        XCTAssertEqual(view.row.key, "process.ppid")
        view.textField.stringValue = "2"
        view.controlTextDidChange(Notification(name: NSControl.textDidChangeNotification, object: view.textField))
        editor.reloadPredicate()
        XCTAssertEqual(mode.edited(editor.objectValue as? NSPredicate),
                       #"event.exec != nil AND process.ppid == 2 AND event.exec.target.signing_id == "a""#)
        view.textField.stringValue = "1"
        view.controlTextDidChange(Notification(name: NSControl.textDidChangeNotification, object: view.textField))
        editor.reloadPredicate()
        XCTAssertEqual(mode.edited(editor.objectValue as? NSPredicate), Self.loaded)
    }

    /// A text written from outside the builder, as Start from an Event writes one, sets the menu to its event.
    func testTheTextChangedElsewhere() throws {
        var mode = PredicateEditorMode(text: "")
        mode.textChanged("event.mmap != nil\nAND event.mmap.protection == 7")
        XCTAssertEqual(mode.mode, .builder)
        XCTAssertEqual(mode.eventChoice, .event("mmap"))
        XCTAssertEqual(mode.loaded, try indicatorPredicate("event.mmap.protection == 7"))
        mode.textChanged("process.ppid == 1")
        XCTAssertEqual(mode.eventChoice, .any)
        mode.select(.text, text: "process.ppid == 1")
        mode.textChanged("event.close != nil")
        mode.select(.builder, text: "event.close != nil")
        XCTAssertEqual(mode.eventChoice, .event("close"))
        XCTAssertNil(mode.loaded)
    }

    // MARK: Whether the rows are open
    /// The text always takes clicks and typing. Only the builder waits for an event: a new predicate switched to the
    /// text, a predicate the builder refuses, which opens in the text, and a builder that failed to show one all
    /// keep the whole predicate editable.
    func testTheTextIsAlwaysOpen() throws {
        var new = PredicateEditorMode(text: "")
        XCTAssertEqual(new.mode, .builder)
        XCTAssertFalse(new.rowsAreOpen)
        new.select(.text, text: "")
        XCTAssertEqual(new.eventChoice, .unchosen)
        XCTAssertTrue(new.rowsAreOpen)
        new.select(.builder, text: "")
        XCTAssertFalse(new.rowsAreOpen)
        XCTAssertEqual(new.choose(.event("exec"), rows: nil), "event.exec != nil")
        XCTAssertTrue(new.rowsAreOpen)

        let refused = PredicateEditorMode(text: "event.exec.args.@sum > 2")
        XCTAssertEqual(refused.mode, .text)
        XCTAssertEqual(refused.eventChoice, .unchosen)
        XCTAssertTrue(refused.rowsAreOpen)

        var failed = PredicateEditorMode(text: "")
        failed.failed()
        XCTAssertEqual(failed.mode, .text)
        XCTAssertTrue(failed.rowsAreOpen)
        XCTAssertTrue(PredicateEditorMode(text: "process.ppid == 1").rowsAreOpen)
    }

    // MARK: Asking for an event
    /// A change that clears no rows is written at once, with the rows the new event has. Back to the loaded event and
    /// rows, it writes the text they were loaded from.
    func testAnEventRequestThatClearsNothing() throws {
        var mode = PredicateEditorMode(text: "event.exec != nil AND event.exec.target.signing_id == 'a'")
        let rows = try indicatorPredicate("event.exec.target.signing_id == 'a'")
        XCTAssertEqual(mode.requestEvent(.event("exec"), rows: rows), .unchanged)
        XCTAssertEqual(mode.requestEvent(.any, rows: rows),
                       .write(#"event.exec.target.signing_id == "a""#))
        XCTAssertEqual(mode.eventChoice, .any)
        XCTAssertNil(mode.pending)
        XCTAssertEqual(mode.generation, 2)
        XCTAssertEqual(mode.requestEvent(.event("exec"), rows: rows),
                       .write("event.exec != nil AND event.exec.target.signing_id == 'a'"))
        XCTAssertEqual(mode.eventChoice, .event("exec"))
    }

    /// A change that clears rows waits, and writes nothing until it's confirmed. Confirming makes it with the rows it
    /// leaves.
    func testAnEventRequestThatClearsRowsIsConfirmed() throws {
        var mode = PredicateEditorMode(text: Self.loaded)
        let rows = try indicatorPredicate("process.ppid == 1 AND event.exec.target.signing_id == 'a'")
        let request = mode.requestEvent(.event("close"), rows: rows)
        guard case .confirm(let ask) = request else { return XCTFail("\(request)") }
        XCTAssertEqual(ask.choice, .event("close"))
        XCTAssertEqual(ask.change.cleared, 1)
        XCTAssertEqual(ask.change.rows, try indicatorPredicate("process.ppid == 1"))
        XCTAssertEqual(mode.pending, ask)
        XCTAssertEqual(mode.eventChoice, .event("exec"))
        XCTAssertEqual(mode.generation, 1)
        XCTAssertEqual(mode.confirm(ask), "event.close != nil AND process.ppid == 1")
        XCTAssertEqual(mode.eventChoice, .event("close"))
        XCTAssertEqual(mode.loaded, try indicatorPredicate("process.ppid == 1"))
        XCTAssertNil(mode.pending)
        XCTAssertEqual(mode.generation, 2)
    }

    /// Cancelling leaves the menu, the rows and the text as they were.
    func testCancellingAnEventRequest() throws {
        var mode = PredicateEditorMode(text: Self.loaded)
        let rows = try indicatorPredicate("process.ppid == 1 AND event.exec.target.signing_id == 'a'")
        XCTAssertNotNil(mode.requestEvent(.event("close"), rows: rows).confirmation)
        mode.cancel()
        XCTAssertNil(mode.pending)
        XCTAssertEqual(mode.eventChoice, .event("exec"))
        XCTAssertEqual(mode.generation, 1)
        XCTAssertEqual(mode.loaded, try indicatorPredicate("process.ppid == 1 AND event.exec.target.signing_id == 'a'"))
        XCTAssertNil(mode.edited(rows))
    }

    /// Under any event the old event is the one the rows name, so rows of another event's keys are rewritten or asked
    /// about, and the menu never says an event its rows can't match.
    func testPickingAnEventUnderAnyEventUsesTheRowsEvent() throws {
        var mode = PredicateEditorMode(text: "event.close.modified == YES")
        XCTAssertEqual(mode.eventChoice, .any)
        let rows = try indicatorPredicate("event.close.modified == YES")
        let request = mode.requestEvent(.event("exec"), rows: rows)
        guard case .confirm(let ask) = request else { return XCTFail("\(request)") }
        XCTAssertEqual(ask.change.cleared, 1)
        XCTAssertNil(ask.change.rows)
        XCTAssertEqual(mode.eventChoice, .any)
        mode.cancel()
        XCTAssertEqual(mode.eventChoice, .any)
        let moved = try indicatorPredicate(#"event.deleteextattr.extattr == "a" AND process.ppid == 1"#)
        var any = PredicateEditorMode(text: #"event.deleteextattr.extattr == "a" AND process.ppid == 1"#)
        XCTAssertEqual(any.eventChoice, .any)
        XCTAssertEqual(any.requestEvent(.event("setextattr"), rows: moved),
                       .write(#"event.setextattr != nil AND event.setextattr.extattr == "a" AND process.ppid == 1"#))
        XCTAssertEqual(any.event, "setextattr")
        var plain = PredicateEditorMode(text: "process.ppid == 1")
        XCTAssertEqual(plain.requestEvent(.event("exec"), rows: try indicatorPredicate("process.ppid == 1")),
                       .write("event.exec != nil AND process.ppid == 1"))
    }
}

private extension PredicateEditorMode.Request {
    /// The change it asks about, or `nil` for any other request.
    var confirmation: PredicateEditorMode.PendingEvent? {
        if case .confirm(let pending) = self { pending } else { nil }
    }
}
