//
//  PredicateEventTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/16/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - The predicate's event
/// Pins how a predicate splits into the event the Event menu shows and the rows beneath it, and joins back: every
/// shipped predicate joins to what it parsed to, the written form parses back to the same split, a key shows without
/// its event's start and reads back whole, and a new event takes the rows' keys it has and clears the ones it doesn't.
final class PredicateEventTests: XCTestCase {
    /// - Parameter text: A predicate's text.
    /// - Returns: It split.
    private func split(_ text: String) throws -> PredicateEvent {
        PredicateEvent.split(try indicatorPredicate(text))
    }

    /// Each text with the event it gives and the rows that remain, written as the builder writes them.
    private static let splits: [(text: String, event: String?, rows: String?)] = [
        ("event.exec != nil", "exec", nil),
        ("event.exec != nil AND process.ppid == 1", "exec", "process.ppid == 1"),
        ("event.exec != nil AND process.ppid == 1 AND process.is_platform_binary == YES", "exec",
         "process.ppid == 1 AND process.is_platform_binary == YES"),
        ("event.exec != nil AND (process.ppid == 1 OR process.ppid == 2)", "exec",
         "process.ppid == 1 OR process.ppid == 2"),
        ("event.exec != nil AND NOT process.ppid == 1", "exec", "NOT process.ppid == 1"),
        ("event.exec != nil AND event.exec.target.signing_id == 'a'", "exec",
         "event.exec.target.signing_id == 'a'"),
        ("event.btm_launch_item_add != nil AND process.ppid == 1", "btm_launch_item_add", "process.ppid == 1"),
        ("process.ppid == 1", nil, "process.ppid == 1"),
        ("process.ppid == 1 AND event.exec != nil", nil, "process.ppid == 1 AND event.exec != nil"),
        ("event.exec != nil OR event.close != nil", nil, "event.exec != nil OR event.close != nil"),
        ("event.exec != nil AND event.close.modified == YES", nil,
         "event.exec != nil AND event.close.modified == YES"),
        ("event.exec != nil AND (process.ppid == 1 OR event.close != nil)", nil,
         "event.exec != nil AND (process.ppid == 1 OR event.close != nil)"),
        ("event.exec == nil AND process.ppid == 1", nil, "event.exec == nil AND process.ppid == 1"),
        ("NOT event.exec != nil", nil, "NOT event.exec != nil"),
        (#"es_event_type == "ES_EVENT_TYPE_NOTIFY_EXEC" AND process.ppid == 1"#, nil,
         #"es_event_type == "ES_EVENT_TYPE_NOTIFY_EXEC" AND process.ppid == 1"#),
        (#"event.exec != nil AND es_event_type == "ES_EVENT_TYPE_NOTIFY_EXEC""#, nil,
         #"event.exec != nil AND es_event_type == "ES_EVENT_TYPE_NOTIFY_EXEC""#),
    ]

    /// A top-level `AND` whose first part is the event's test gives that event. A predicate that names several events,
    /// compares `es_event_type`, or names none shows every part as rows.
    func testSplitting() throws {
        for (text, event, rows) in Self.splits {
            let split = try split(text)
            XCTAssertEqual(split.event, event, text)
            XCTAssertEqual(split.rows, try rows.map(indicatorPredicate), text)
        }
        XCTAssertEqual(PredicateEvent.split(nil), PredicateEvent(event: nil, rows: nil))
    }

    /// Joining what was split gives the predicate that was split, and the text it's written as splits the same way.
    func testJoiningRoundTrips() throws {
        for (text, event, _) in Self.splits {
            let parsed = try indicatorPredicate(text)
            let split = PredicateEvent.split(parsed)
            XCTAssertEqual(PredicateEvent.joined(split.event, split.rows), parsed, text)
            let written = PredicateBuilder.text(of: PredicateEvent.joined(split.event, split.rows))
            XCTAssertEqual(PredicateEvent.split(try indicatorPredicate(written)), split, written)
            XCTAssertEqual(PredicateEvent.split(try indicatorPredicate(written)).event, event, written)
        }
    }

    /// The text written for an event and rows: the event's test, then the rows after it in one `AND`, with a group in
    /// parentheses and rows of an `AND` joining it.
    func testWritingTheJoinedText() throws {
        let rows = { try self.indicatorPredicate($0) }
        let write = { (event: String?, text: String?) -> String in
            PredicateBuilder.text(of: PredicateEvent.joined(event, try text.map(rows)))
        }
        XCTAssertEqual(try write("exec", nil), "event.exec != nil")
        XCTAssertEqual(try write("exec", "process.ppid == 1"), "event.exec != nil AND process.ppid == 1")
        XCTAssertEqual(try write("exec", "process.ppid == 1 OR process.ppid == 2"),
                       "event.exec != nil AND (process.ppid == 1 OR process.ppid == 2)")
        XCTAssertEqual(try write("exec", "process.ppid == 1 AND process.ppid != 2"),
                       "event.exec != nil AND process.ppid == 1 AND process.ppid != 2")
        XCTAssertEqual(try write(nil, "process.ppid == 1"), "process.ppid == 1")
        XCTAssertEqual(try write(nil, nil), "")
    }

    /// Every shipped and default indicator's predicate joins to what it parsed to, whether it names an event or not.
    func testShippedPredicatesRoundTrip() throws {
        var named = 0
        let shipped = try shippedPredicates()
        for predicate in shipped {
            let parsed = try indicatorPredicate(predicate.text)
            let split = PredicateEvent.split(parsed)
            XCTAssertEqual(PredicateEvent.joined(split.event, split.rows), parsed, predicate.name)
            if let event = split.event {
                named += 1
                XCTAssertNotNil(RecordKeyPaths.shared.nodes["event." + event], predicate.name)
                XCTAssertFalse(split.rows?.contains { $0.namedKeyPath == "event." + event } ?? false, predicate.name)
            }
        }
        XCTAssertGreaterThan(named, shipped.count / 2)
    }

    /// The menu lists every event the record has by its readable name, in that order.
    func testTheEventsAndTheirNames() {
        XCTAssertEqual(PredicateEvent.name(of: "exec"), "Exec")
        XCTAssertEqual(PredicateEvent.name(of: "btm_launch_item_add"), "Btm launch item add")
        let children = RecordKeyPaths.shared.nodes["event"]?.children ?? []
        XCTAssertGreaterThan(PredicateEvent.all.count, 50)
        XCTAssertEqual(Set(PredicateEvent.all), Set(children).intersection(PredicateEvent.all))
        for event in ["exec", "close", "new_flow", "btm_launch_item_add"] {
            XCTAssertTrue(PredicateEvent.all.contains(event), event)
        }
        let named = PredicateEvent.all.map(PredicateEvent.name(of:))
        XCTAssertEqual(named, named.sorted())
    }

    /// A key shows without its event's start, and any key typed, picked or shown reads back whole: a record's, as
    /// `process.signing_id`, stays as it is, and so does one of another event, which names it.
    func testShortKeys() throws {
        XCTAssertEqual(PredicateEvent.shortKey("event.exec.target.signing_id", event: "exec"), "target.signing_id")
        XCTAssertEqual(PredicateEvent.shortKey("event.exec.target.signing_id", event: "close"),
                       "event.exec.target.signing_id")
        XCTAssertEqual(PredicateEvent.shortKey("event.exec.target.signing_id", event: nil),
                       "event.exec.target.signing_id")
        XCTAssertEqual(PredicateEvent.shortKey("event.exec", event: "exec"), "event.exec")
        XCTAssertEqual(PredicateEvent.shortKey("process.signing_id", event: "exec"), "process.signing_id")
        XCTAssertEqual(PredicateEvent.wholeKey("target.signing_id", event: "exec"), "event.exec.target.signing_id")
        XCTAssertEqual(PredicateEvent.wholeKey("process.signing_id", event: "exec"), "process.signing_id")
        XCTAssertEqual(PredicateEvent.wholeKey("event.close.file_type", event: "exec"), "event.close.file_type")
        XCTAssertEqual(PredicateEvent.wholeKey("lineage.paths", event: "exec"), "lineage.paths")
        XCTAssertEqual(PredicateEvent.wholeKey("es_event_type", event: "exec"), "es_event_type")
        XCTAssertEqual(PredicateEvent.wholeKey("target.signing_id", event: nil), "target.signing_id")
        XCTAssertEqual(PredicateEvent.wholeKey("", event: "exec"), "")
        var whole = 0
        for path in KeyPathChoices.all where path.hasPrefix("event.") && path.split(separator: ".").count > 2 {
            let event = String(path.split(separator: ".")[1])
            let short = PredicateEvent.shortKey(path, event: event)
            XCTAssertEqual(PredicateEvent.wholeKey(short, event: event), path)
            whole += short == path ? 1 : 0
        }
        /// A key that starts like a key of the record, as an event's `action_type` does, is shown whole.
        XCTAssertGreaterThan(whole, 0)
        XCTAssertLessThan(whole, 100)
    }

    // MARK: Changing the event
    /// A row that names the old event's key names the new event's when it has the same one, of the same kind, and the
    /// rows that don't are left alone.
    func testAChangeRewritesTheKeysTheNewEventHas() throws {
        let rows = try indicatorPredicate(#"event.deleteextattr.extattr == "a" AND process.ppid == 1"#)
        let change = PredicateEvent.rewriting(rows, from: "deleteextattr", to: "setextattr")
        XCTAssertEqual(change.cleared, 0)
        XCTAssertEqual(change.rows, try indicatorPredicate(#"event.setextattr.extattr == "a" AND process.ppid == 1"#))
    }

    /// A row the new event has no key for is cleared, a group left with no rows goes with it, and a row inside
    /// `NOT` counts as one row.
    func testAChangeClearsTheKeysTheNewEventLacks() throws {
        let rows = try indicatorPredicate(#"""
            event.exec.command_line CONTAINS "a" AND process.ppid == 1
            AND (event.exec.target.signing_id == "b" OR event.exec.command_line == "c")
            AND NOT event.exec.command_line == "d" AND event.exec.target.is_adhoc_signed == YES
            """#)
        let change = PredicateEvent.rewriting(rows, from: "exec", to: "close")
        XCTAssertEqual(change.cleared, 5)
        XCTAssertEqual(change.rows, try indicatorPredicate("process.ppid == 1"))
        let only = PredicateEvent.rewriting(try indicatorPredicate(#"event.exec.command_line == "a""#), from: "exec",
                                            to: "close")
        XCTAssertEqual(only.cleared, 1)
        XCTAssertNil(only.rows)
    }

    /// A key of the same name that holds another kind, or that `ANY` compares only in one event, isn't the same key.
    func testAChangeKeepsKinds() throws {
        let offered = Set(KeyPathChoices.all)
        var pairs = 0
        for path in KeyPathChoices.all where path.split(separator: ".").count > 2 && path.hasPrefix("event.") {
            let old = String(path.split(separator: ".")[1])
            let suffix = path.dropFirst("event.".count + old.count)
            for new in PredicateEvent.all where new != old && offered.contains("event." + new + suffix) {
                let moved = "event." + new + suffix
                pairs += 1
                let sameKind = PredicateBuilderRow.kind(of: path) == PredicateBuilderRow.kind(of: moved)
                    && PredicateBuilderRow.comparesWithAny(path) == PredicateBuilderRow.comparesWithAny(moved)
                var row = PredicateBuilderRow.blank
                row.setKey(path)
                let change = PredicateEvent.rewriting(row.predicate, from: old, to: new)
                XCTAssertEqual(change.cleared, sameKind ? 0 : 1, "\(path) to \(moved)")
            }
        }
        XCTAssertGreaterThan(pairs, 20)
    }

    /// Nothing is rewritten or cleared for any event or none, whose rows name their keys whole.
    func testNoChangeWithoutBothEvents() throws {
        let rows = try indicatorPredicate(#"event.exec.command_line == "a" AND process.ppid == 1"#)
        for (old, new) in [(nil, "close"), ("exec", nil), (nil, nil), ("exec", "exec")] as [(String?, String?)] {
            let change = PredicateEvent.rewriting(rows, from: old, to: new)
            XCTAssertEqual(change.rows, rows)
            XCTAssertEqual(change.cleared, 0)
        }
        XCTAssertEqual(PredicateEvent.rewriting(nil, from: "exec", to: "close").cleared, 0)
    }

    /// Under any event the rows name the event that is changed from: rows of `event.close` keys, with exec picked,
    /// are cleared, as for a menu that said Close.
    func testAChangeFromAnyEventUsesTheEventTheRowsName() throws {
        let rows = try indicatorPredicate("event.close.modified == YES AND process.ppid == 1")
        let derived = KeyPathChoices.event(in: rows)
        XCTAssertEqual(derived, "close")
        let change = PredicateEvent.rewriting(rows, from: derived, to: "exec")
        XCTAssertEqual(change.cleared, 1)
        XCTAssertEqual(change.rows, try indicatorPredicate("process.ppid == 1"))
        XCTAssertNil(KeyPathChoices.event(in: try indicatorPredicate("process.ppid == 1")))
        XCTAssertNil(KeyPathChoices.event(in: try indicatorPredicate(
            "event.close.modified == YES AND event.exec.target.is_adhoc_signed == YES")))
    }
}
