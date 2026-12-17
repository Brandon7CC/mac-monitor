//
//  PredicateBuilderOperatorMenuTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/16/26.
//

import XCTest
import AppKit
@testable import SutroESFramework


// MARK: - Operator menu
/// Pins which operators a row's menu offers for its key. `MATCHES` is never offered, since the Security Extension
/// refuses it. A check for `nil` is offered only for a key that can be missing or null, and never for an array's size
/// or a key `ANY` compares. A saved row keeps the operator it has, and a key picked later replaces one its key
/// doesn't offer with `==`. Every operator a row offers compiles.
@MainActor
final class PredicateBuilderOperatorMenuTests: XCTestCase {
    /// - Parameters:
    ///   - key: A key path.
    ///   - event: The event picked in the Event menu, or `nil` for any event.
    /// - Returns: A row on the key, as picking it makes.
    private func row(_ key: String, event: String?) -> PredicateBuilderRow {
        var row = PredicateBuilderRow.blank
        row.setKey(key, event: event)
        return row
    }

    /// - Parameters:
    ///   - key: A key path.
    ///   - event: The event picked in the Event menu, or `nil` for any event.
    /// - Returns: The titles its menu offers, as the row says them.
    private func titles(_ key: String, event: String?) -> [String] {
        let row = row(key, event: event)
        return row.offeredOperators(event: event).map(row.title(of:))
    }

    /// - Parameter titles: A menu's titles.
    /// - Returns: Are any of them a check for `nil`?
    private func offersNil(_ titles: [String]) -> Bool {
        titles.contains { $0.hasSuffix("nil") }
    }

    /// The row's view for a predicate, in an editor with the event picked.
    ///
    /// - Parameters:
    ///   - text: A predicate of one row.
    ///   - event: The event picked in the Event menu, or `nil` for any event.
    /// - Returns: The editor and its row's view.
    private func view(_ text: String, event: String?) throws
        -> (editor: PredicateBuilderEditor, view: PredicateBuilderRowView) {
        let editor = try XCTUnwrap(builderEditor(collections: ["programs"]) as? PredicateBuilderEditor)
        editor.event = event
        XCTAssertTrue(PredicateBuilder.show(try accepted(text), in: editor), text)
        return (editor, try XCTUnwrap(PredicateBuilder.rowViews(in: editor).first, text))
    }

    /// - Parameter view: A row's view.
    /// - Returns: The titles its operator menu shows, as the menu has them, separators as `-`.
    private func menu(_ view: PredicateBuilderRowView) -> [String] {
        view.operatorMenu.menu?.items.map { $0.isSeparatorItem ? "-" : $0.title } ?? []
    }

    // MARK: MATCHES
    /// The Security Extension refuses `MATCHES`, and every context the builder shows in is an indicator's, so no key
    /// is offered it or `NOT MATCHES`.
    func testMatchesIsNeverOffered() {
        XCTAssertNotNil(IndicatorCompiler.problem(with: #"event.exec != nil AND process.signing_id MATCHES "a.*""#))
        XCTAssertTrue(PredicateBuilderRow.operators.contains { $0.type == .matches })
        for event in [nil, "exec"] as [String?] {
            for key in ["process.signing_id", "event.exec.command_line", "event.exec.args", "lineage.parent.team_id"] {
                let row = row(key, event: event)
                XCTAssertFalse(row.offeredOperators(event: event).contains { $0.type == .matches }, key)
                XCTAssertFalse(titles(key, event: event).contains { $0.contains("MATCHES") }, key)
            }
        }
    }

    // MARK: nil
    /// An array's size is always a number, so it's never compared with `nil`.
    func testNoNilCheckOnACount() {
        for event in [nil, "exec"] as [String?] {
            XCTAssertEqual(titles("event.exec.args.@count", event: event), [
                "==", "!=", "<", "<=", ">", ">=", "IN", "NOT IN",
            ])
        }
    }

    /// `ANY` of a list's value compared with `nil` is never true, and the compiler refuses a list compared without
    /// `ANY`, so a key that `ANY` compares offers no check for `nil`.
    func testNoNilCheckOnAnAnyKey() {
        let keys = ["event.exec.args", "event.exec.env", "event.exec.fds.type", "lineage.paths",
                    "launched_by.signing_ids"]
        for key in keys {
            let offered = titles(key, event: "exec")
            XCTAssertTrue(row(key, event: "exec").isAny, key)
            XCTAssertFalse(offersNil(offered), "\(key): \(offered)")
            XCTAssertEqual(offered.first, "ANY ==", key)
        }
    }

    /// The schema says a key is always there and never null, so it's compared with `nil` only when the event it
    /// belongs to may be missing: any event, or another event than the key's.
    func testNoNilCheckOnARequiredKey() {
        XCTAssertFalse(offersNil(titles("event.exec.command_line", event: "exec")))
        XCTAssertFalse(offersNil(titles("event.exec.target.pid", event: "exec")))
        XCTAssertFalse(offersNil(titles("process.pid", event: nil)))
        XCTAssertFalse(offersNil(titles("process.pid", event: "exec")))
        XCTAssertTrue(offersNil(titles("event.exec.command_line", event: nil)))
        XCTAssertTrue(offersNil(titles("event.exec.command_line", event: "close")))
    }

    /// A key the schema lets be null, or leaves out, is offered `nil` with any event picked, and an event's own
    /// optional key, too.
    func testNilChecksOnAKeyThatCanBeMissingOrNull() {
        for (key, event) in [("process.signing_id", "exec"), ("process.signing_id", nil), ("process.team_id", "exec"),
                             ("event.exec.executable_age_ms", "exec"), ("event.exec.dyld_exec_path", "exec"),
                             ("process.euid_human", "exec"), ("lineage.parent.executable.path", "exec"),
                             ("lineage.process.command_line", nil)] as [(String, String?)] {
            let offered = titles(key, event: event)
            XCTAssertEqual(Array(offered.suffix(2)), ["== nil", "!= nil"], "\(key): \(offered)")
        }
    }

    // MARK: Saved rows
    /// A row that uses an operator its key no longer offers keeps it in its menu, in its place, checked.
    func testASavedOperatorStaysInTheMenu() throws {
        let cases: [(text: String, event: String?, title: String)] = [
            ("event.exec.args.@count == nil", "exec", "== nil"),
            ("ANY event.exec.args != nil", "exec", "ANY != nil"),
            ("event.exec.command_line == nil", "exec", "== nil"),
            (#"process.signing_id MATCHES "a.*""#, "exec", "MATCHES"),
            (#"NOT process.signing_id MATCHES "a.*""#, nil, "NOT MATCHES"),
        ]
        for (text, event, title) in cases {
            let row = try PredicateBuilderRow(try accepted(text))
            let offered = row.offeredOperators(event: event).map(row.title(of:))
            XCTAssertTrue(offered.contains(title), "\(text): \(offered)")
            XCTAssertEqual(row.offeredOperators(event: event).filter { $0 == row.op }.count, 1, text)
            let shown = try view(text, event: event)
            let selected = shown.view.operatorMenu.selectedItem
            XCTAssertEqual(selected?.title, title, text)
            XCTAssertEqual(selected?.state, .on, text)
            shown.editor.reloadPredicate()
            XCTAssertEqual(shown.editor.objectValue as? NSPredicate, try accepted(text), "Opening rewrote \(text).")
        }
    }

    /// Only the saved operator stays: the menu doesn't offer the other operators its key hides.
    func testOnlyTheSavedOperatorStays() throws {
        let shown = try view("event.exec.args.@count == nil", event: "exec")
        XCTAssertEqual(menu(shown.view), ["==", "!=", "-", "<", "<=", ">", ">=", "-", "IN", "NOT IN", "-", "== nil"])
        let matches = try view(#"NOT process.signing_id MATCHES "a.*""#, event: nil)
        let titles = menu(matches.view)
        XCTAssertTrue(titles.contains("NOT MATCHES"))
        XCTAssertFalse(titles.contains("MATCHES"))
    }

    /// A key picked later replaces an operator it doesn't offer with `==`, of the same kind of key or another, and
    /// keeps one it does.
    func testPickingAKeyReplacesAnOperatorItDoesNotOffer() throws {
        let cases: [(text: String, key: String, title: String)] = [
            ("process.signing_id == nil", "event.exec.command_line", "=="),
            ("process.signing_id != nil", "process.team_id", "!= nil"),
            ("event.exec.executable_age_ms != nil", "event.exec.args.@count", "=="),
            ("process.signing_id != nil", "event.exec.args", "ANY =="),
            (#"process.signing_id MATCHES "a.*""#, "process.team_id", "=="),
            (#"process.signing_id CONTAINS "a""#, "event.exec.command_line", "CONTAINS"),
        ]
        for (text, key, title) in cases {
            var row = try PredicateBuilderRow(try accepted(text))
            row.setKey(key, event: "exec")
            XCTAssertEqual(row.title(of: row.op), title, "\(text) to \(key)")
        }
    }

    /// Picking the key a row already has leaves its operator as it is, though the key doesn't offer it.
    func testPickingTheSameKeyKeepsTheOperator() throws {
        var row = try PredicateBuilderRow(try accepted("event.exec.command_line == nil"))
        row.setKey("event.exec.command_line", event: "exec")
        XCTAssertEqual(row.op.title, "== nil")
        let shown = try view("event.exec.command_line == nil", event: "exec")
        shown.view.pickKey("event.exec.command_line")
        XCTAssertEqual(shown.view.operatorMenu.titleOfSelectedItem, "== nil")
        XCTAssertEqual(PredicateBuilder.text(of: shown.view.row.predicate), "event.exec.command_line == nil")
    }

    /// Picking a key in a row's view replaces the operator in its menu, and the text that's written follows.
    func testPickingAKeyInTheViewReplacesTheOperator() throws {
        let shown = try view("process.signing_id == nil", event: "exec")
        shown.view.pickKey("event.exec.command_line")
        XCTAssertEqual(shown.view.operatorMenu.titleOfSelectedItem, "==")
        XCTAssertFalse(menu(shown.view).contains("== nil"))
        XCTAssertEqual(PredicateBuilder.text(of: shown.view.row.predicate), #"event.exec.command_line == """#)
    }

    /// A row's menu follows the event picked in the Event menu, which the row's view reads from its editor: with any
    /// event, a key of an event's can be missing, and with that event picked it can't.
    func testTheMenuFollowsTheEventPicked() throws {
        let text = #"event.exec.command_line == "a""#
        XCTAssertTrue(menu(try view(text, event: nil).view).contains("== nil"))
        XCTAssertTrue(menu(try view(text, event: "close").view).contains("== nil"))
        let exec = menu(try view(text, event: "exec").view)
        XCTAssertFalse(exec.contains("== nil"))
        XCTAssertFalse(exec.contains("!= nil"))
        XCTAssertFalse(exec.contains("MATCHES"))
        XCTAssertEqual(exec.first, "==")
    }

    // MARK: Agreement with the compiler
    /// Every operator the menu offers, for each key the builder lists with any event picked and with each of the
    /// events, compiles with a value of the key's kind, with no options and with `[c]` and `[d]` where the row takes
    /// them. A collection operator isn't compiled: an indicator expands `$name` to a set before it compiles, so its
    /// set twin, which the same kinds offer, stands for it. An event's payload and `es_event_type` are left out,
    /// since they name the event.
    func testEveryOperatorOfferedCompiles() {
        let events = PredicateEventTypes.payloads.keys.map { String($0.dropFirst("event.".count)) }.sorted()
        XCTAssertGreaterThan(events.count, 50)
        var compiled = 0
        for event in [nil] + events as [String?] {
            let scope = KeyPathChoices.Scope(event: event, onlyEvent: event != nil)
            let keys = KeyPathChoices.sections("", scope: scope).flatMap(\.choices).map(\.path)
                .filter { PredicateEventTypes.payloads[$0] == nil && $0 != "es_event_type" }
            XCTAssertGreaterThan(keys.count, 50, event ?? "any event")
            for key in keys {
                var row = row(key, event: event)
                let named = event ?? (key.hasPrefix("event.") ? String(key.split(separator: ".")[1]) : "exec")
                let offered = row.offeredOperators(event: event)
                for op in offered where op.shape == .collection {
                    let hasTwin = offered.contains {
                        $0.shape == .set && $0.type == op.type && $0.negated == op.negated
                    }
                    XCTAssertTrue(hasTwin, "\(key): \(op.title) has no set twin")
                }
                for op in offered where op.shape != .collection {
                    for options in [[], [.caseInsensitive, .diacriticInsensitive]] as [NSComparisonPredicate.Options] {
                        row.setOperator(op)
                        row.options = options
                        if !row.takesOptions, !options.isEmpty { continue }
                        let typed = row.kind == .number ? "1" : "a"
                        if case .text = row.value { row.setTyped(.text(typed)) }
                        if case .set = row.value { row.setTyped(.set([typed])) }
                        let text = "event.\(named) != nil AND " + PredicateBuilder.text(of: row.predicate)
                        let problem = IndicatorCompiler.problem(with: text)
                        XCTAssertNil(problem, "\(text) (\(event ?? "any event")): \(problem.map { "\($0)" } ?? "")")
                        compiled += 1
                    }
                }
            }
        }
        XCTAssertGreaterThan(compiled, 100_000)
    }
}
