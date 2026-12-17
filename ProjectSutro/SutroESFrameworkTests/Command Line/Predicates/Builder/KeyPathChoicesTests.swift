//
//  KeyPathChoicesTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/10/26.
//

import XCTest
import AppKit
@testable import SutroESFramework


// MARK: - The key list
/// Pins what the builder's key list offers: the event a predicate is about, the sections in their order with that
/// event's key paths first, what each key path holds, and the list's keys in a row: Down Arrow shows it, Return picks.
@MainActor
final class KeyPathChoicesTests: XCTestCase {
    /// A predicate names its event by `es_event_type` or by a key path under `event`, and one naming none, or more
    /// than one, has none.
    func testThePredicatesEvent() throws {
        let cases: [(text: String, event: String?)] = [
            ("event.exec != nil", "exec"),
            (#"es_event_type == "ES_EVENT_TYPE_NOTIFY_EXEC" AND process.ppid == 1"#, "exec"),
            (#"es_event_type == "ES_EVENT_TYPE_AUTH_OPEN""#, "open"),
            (#"NOT (process.ppid == 1 OR event.close.modified == YES)"#, "close"),
            (#"event.exec != nil AND event.exec.target.ppid == 1"#, "exec"),
            (#"es_event_type IN {"ES_EVENT_TYPE_NOTIFY_EXEC", "ES_EVENT_TYPE_NOTIFY_CLOSE"}"#, nil),
            (#"event.exec != nil OR event.close != nil"#, nil),
            (#"process.signing_id == "com.apple.ls""#, nil),
        ]
        for (text, event) in cases {
            XCTAssertEqual(KeyPathChoices.event(in: NSPredicate(format: text)), event, text)
        }
        XCTAssertNil(KeyPathChoices.event(in: nil))
    }

    /// Every event the record has is found by its key under `event`.
    func testEveryEventIsFound() throws {
        let events = try XCTUnwrap(RecordKeyPaths.shared.nodes["event"]).children
        XCTAssertGreaterThan(events.count, 50)
        for event in events {
            XCTAssertEqual(KeyPathChoices.event(in: NSPredicate(format: "event.\(event) != nil")), event, event)
        }
    }

    /// With an event, its key paths come first, then the process's, the record's, the ancestors' and every other
    /// event's. Without one, the record's come first and the events' last. Every key path is listed once.
    func testSectionsInOrder() {
        let exec = KeyPathChoices.sections("", event: "exec")
        XCTAssertEqual(exec.map(\.title), ["Exec event", "Process", "Record", "Ancestors", "Other events"])
        XCTAssertTrue(exec[0].choices.allSatisfy { $0.path.hasPrefix("event.exec") })
        XCTAssertTrue(exec[1].choices.allSatisfy { $0.path.hasPrefix("process.") })
        XCTAssertTrue(exec[3].choices.allSatisfy { $0.path.hasPrefix("lineage.") || $0.path.hasPrefix("launched_by.") })
        XCTAssertTrue(exec[3].choices.contains { $0.path.hasPrefix("launched_by.") })
        XCTAssertFalse(exec[4].choices.contains { $0.path.hasPrefix("event.exec.") })
        XCTAssertEqual(exec.flatMap(\.choices).map(\.path).sorted(), KeyPathChoices.all)
        let none = KeyPathChoices.sections("", event: nil)
        XCTAssertEqual(none.map(\.title), ["Record", "Process", "Ancestors", "Events"])
        XCTAssertEqual(none.flatMap(\.choices).count, KeyPathChoices.all.count)
    }

    /// Typing narrows every section, and sections left empty are dropped.
    func testTypingNarrowsTheSections() {
        let sections = KeyPathChoices.sections("signing_id", event: "exec")
        XCTAssertEqual(sections.first?.title, "Exec event")
        XCTAssertFalse(sections.contains { $0.choices.isEmpty })
        XCTAssertTrue(sections.allSatisfy { $0.choices.allSatisfy { $0.path.lowercased().contains("signing_id") } })
        let choices = KeyPathChoices()
        choices.event = "exec"
        choices.typed = "process.sign"
        XCTAssertEqual(choices.matches.first, "process.signing_id")
    }

    /// The list says what each key path holds.
    func testWhatEachKeyPathHolds() {
        let kinds = Dictionary(KeyPathChoices.sections("", event: nil).flatMap(\.choices).map { ($0.path, $0.kind) },
                               uniquingKeysWith: { first, _ in first })
        XCTAssertEqual(kinds["process.signing_id"], "text")
        XCTAssertEqual(kinds["process.ppid"], "number")
        XCTAssertEqual(kinds["process.is_platform_binary"], "yes or no")
        XCTAssertEqual(kinds["event.exec.args"], "list")
        XCTAssertEqual(kinds["event.exec"], "object")
        XCTAssertEqual(kinds["lineage.parent.command_line"], "text")
    }

    /// The list counts the values the value picker lists for a key, which it shows in place of what the key holds,
    /// and grays each key path's start, which names where it is.
    func testValuesAndPrefixes() {
        let choices = Dictionary(KeyPathChoices.sections("", event: nil).flatMap(\.choices).map { ($0.path, $0) },
                                 uniquingKeysWith: { first, _ in first })
        XCTAssertEqual(choices["process.codesigning_flag_names"]?.values, 28)
        XCTAssertEqual(choices["process.executable.path"]?.values, 0)
        XCTAssertGreaterThan(choices["event.close.file_type"]?.values ?? 0, 0)
        XCTAssertGreaterThan(choices["lineage.codesigning_types"]?.values ?? 0, 0)
        XCTAssertEqual(KeyPathChoices.prefix(of: "event.close.file_type"), "event.close.")
        XCTAssertEqual(KeyPathChoices.prefix(of: "event.close"), "event.")
        XCTAssertEqual(KeyPathChoices.prefix(of: "process.executable.path"), "process.")
        XCTAssertEqual(KeyPathChoices.prefix(of: "lineage.codesigning_types"), "lineage.")
        XCTAssertEqual(KeyPathChoices.prefix(of: "es_event_type"), "")
    }

    /// The list leaves out what the Security Extension can't compare: an object, an array of objects, and an object
    /// inside one. It keeps the values, lists of strings, each event's payload, which names its type, and each key of
    /// an array's objects, which a row compares with `ANY`. A rule holding one it leaves out still shows it.
    func testItOffersOnlyWhatTheSecurityExtensionCompares() throws {
        for path in ["event.exec.fds", "event.exec.fds.pipe", "event.exec.target", "event.exec.target.executable",
                     "process", "event.exec.certificate_chain", "indicators", "indicators.name"] {
            XCTAssertFalse(KeyPathChoices.all.contains(path), path)
        }
        for path in ["event.exec", "event.exec.target.executable.path", "event.exec.args", "event.exec.last_fd",
                     "process.signing_id", "process.ppid", "es_event_type", "lineage.parent.command_line",
                     "event.gatekeeper_user_override.file_type", "event.exec.fds.fd", "event.exec.fds.type",
                     "event.exec.fds.pipe.pipe_id", "event.exec.certificate_chain.summary"] {
            XCTAssertTrue(KeyPathChoices.all.contains(path), path)
        }
        let row = try PredicateBuilderRow(NSPredicate(format: "event.exec.fds.pipe != nil"))
        XCTAssertEqual(row.key, "event.exec.fds.pipe")
    }

    /// The list agrees with the compiler on every key path a record has: it offers one when the Security Extension
    /// compares it, alone or with `ANY`, or when it's an event's payload. A row on each key it offers but a payload
    /// compiles, and a row that writes `ANY` compiles with every operator it offers but `MATCHES`, which only the
    /// search takes. `es_event_type` is left out, since no event's type is "a".
    func testTheListAgreesWithTheCompiler() throws {
        let exec = "event.exec != nil AND "
        for path in RecordKeyPaths.shared.paths {
            let key = ValuePredicate.keyPath(path)
            let compiles = ["\(key) != nil", "ANY \(key) != nil"].contains {
                IndicatorCompiler.problem(with: exec + $0) == nil
            }
            let offered = KeyPathChoices.all.contains(path)
            XCTAssertEqual(offered, PredicateEventTypes.payloads[path] != nil || compiles, path)
        }
        let plain = PredicateBuilderRow.operators.filter { ["==", "!=", "!= nil"].contains($0.title) }
        for path in KeyPathChoices.all where PredicateEventTypes.payloads[path] == nil && path != "es_event_type" {
            var row = PredicateBuilderRow.blank
            row.setKey(path)
            let operators = row.isAny ? PredicateBuilderRow.operators(for: row.kind) : plain
            for op in operators where op.shape != .collection && op.type != .matches && op.kinds.contains(row.kind) {
                row.setOperator(op)
                let typed = row.kind == .number ? "1" : "a"
                if case .text = row.value { row.setTyped(.text(typed)) }
                if case .set = row.value { row.setTyped(.set([typed])) }
                let text = PredicateBuilder.text(of: row.predicate)
                XCTAssertNil(IndicatorCompiler.problem(with: exec + text), text)
            }
        }
    }

    /// A row on a key of an array's objects, or on a list of strings, compares any of them: picking one writes
    /// `ANY`, and a rule with `ANY` of one shows as that row. Its operators say `ANY`, and `NONE` for one inside
    /// `NOT`, which holds when no value does.
    func testARowOnAKeyInsideAListWritesAny() throws {
        let shown = try builderRoundTrip("ANY event.exec.fds.pipe.pipe_id == 4242")
        XCTAssertEqual(shown.shown, shown.parsed)
        let view = try XCTUnwrap(PredicateBuilder.rowViews(in: shown.editor).first)
        XCTAssertEqual(view.row.key, "event.exec.fds.pipe.pipe_id")
        XCTAssertEqual(view.row.kind, .number)
        XCTAssertEqual(view.operatorMenu.titleOfSelectedItem, "ANY ==")
        view.pickKey("event.exec.fds.type")
        XCTAssertEqual(PredicateBuilder.text(of: view.row.predicate), #"ANY event.exec.fds.type == "4242""#)
        XCTAssertEqual(PredicateBuilderRow.operators(for: .string).map(view.row.title(of:)), [
            "ANY ==", "ANY !=", "ANY CONTAINS", "NONE CONTAINS", "ANY BEGINSWITH", "NONE BEGINSWITH",
            "ANY ENDSWITH", "NONE ENDSWITH", "ANY LIKE", "NONE LIKE", "ANY MATCHES", "NONE MATCHES",
            "ANY IN", "NONE IN", "ANY IN $", "NONE IN $", "ANY == nil", "ANY != nil",
        ])
        view.pickKey("process.signing_id")
        XCTAssertEqual(PredicateBuilder.text(of: view.row.predicate), #"process.signing_id == "4242""#)
        XCTAssertEqual(view.operatorMenu.titleOfSelectedItem, "==")
        let shownTitles = [
            (#"NONE event.exec.fds.type CONTAINS "PIPE""#, "NONE CONTAINS"),
            (#"NOT ANY event.exec.fds.fd IN {0, 1}"#, "NONE IN"),
            (#"ANY event.exec.args == "-c""#, "ANY =="),
            (#"NONE lineage.paths BEGINSWITH "/tmp/""#, "NONE BEGINSWITH"),
        ]
        for (text, title) in shownTitles {
            let shown = try builderRoundTrip(text)
            XCTAssertEqual(shown.shown, shown.parsed, text)
            let view = try XCTUnwrap(PredicateBuilder.rowViews(in: shown.editor).first)
            XCTAssertTrue(view.row.isAny, text)
            XCTAssertEqual(view.operatorMenu.titleOfSelectedItem, title, text)
        }
    }

    /// In a row's key field, Down Arrow shows the list with the row's key selected, Down moves to the next key path,
    /// and Return picks it, which the field and the row then have. Escape closes the list.
    func testTheListsKeys() throws {
        let editor = try builderRoundTrip(#"event.exec.target.ppid == 1"#).editor
        let view = try XCTUnwrap(PredicateBuilder.rowViews(in: editor).first)
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 600, height: 300), styleMask: [.titled],
                              backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = editor
        XCTAssertTrue(window.makeFirstResponder(view.keyField))
        let field = try XCTUnwrap(view.keyField.currentEditor() as? NSTextView)
        XCTAssertTrue(view.control(view.keyField, textView: field, doCommandBy: #selector(NSResponder.moveDown(_:))))
        XCTAssertTrue(view.keyList.isShown)
        XCTAssertEqual(view.keys.event, "exec")
        let next = try XCTUnwrap(view.keys.matches.firstIndex(of: "event.exec.target.ppid")).advanced(by: 1)
        XCTAssertTrue(view.control(view.keyField, textView: field, doCommandBy: #selector(NSResponder.moveDown(_:))))
        XCTAssertTrue(view.control(view.keyField, textView: field,
                                   doCommandBy: #selector(NSResponder.insertNewline(_:))))
        XCTAssertFalse(view.keyList.isShown)
        XCTAssertEqual(view.row.key, view.keys.matches[next])
        XCTAssertEqual(view.keyField.stringValue, view.keys.matches[next])
        XCTAssertTrue(view.control(view.keyField, textView: field, doCommandBy: #selector(NSResponder.moveDown(_:))))
        XCTAssertTrue(view.control(view.keyField, textView: field,
                                   doCommandBy: #selector(NSResponder.cancelOperation(_:))))
        XCTAssertFalse(view.keyList.isShown)
        XCTAssertFalse(view.control(view.keyField, textView: field,
                                    doCommandBy: #selector(NSResponder.insertNewline(_:))))
        window.close()
    }
}
