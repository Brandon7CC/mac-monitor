//
//  PredicateBuilderCountTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/16/26.
//

import XCTest
import AppKit
@testable import SutroESFramework


// MARK: - Array counts
/// Pins an array's size (`event.exec.args.@count`, a number) as a row's key: every count the key list offers is a
/// number key the Security Extension compiles, a count row never writes `ANY`, the aggregates and counts the compiler
/// refuses are refused in words, and counts are in a row's key list and not in a link's or a threshold's.
@MainActor
final class PredicateBuilderCountTests: XCTestCase {

    /// - Parameter text: A rule's rows, which the Security Extension runs on an event.
    /// - Returns: Why it can't run them, or `nil`.
    private func problem(_ text: String) -> String? {
        IndicatorCompiler.problem(with: "event.exec != nil AND (\(text))").map { "\($0)" }
    }

    /// - Returns: Every array's size the key list offers.
    private var counts: [String] {
        KeyPathChoices.all.filter { $0.hasSuffix("." + RecordSchema.count) }
    }

    /// - Parameter path: A key path.
    /// - Returns: Its choice in the key list.
    private func choice(_ path: String) -> KeyPathChoices.Choice? {
        KeyPathChoices.sections(path, scope: KeyPathChoices.Scope()).flatMap(\.choices).first { $0.path == path }
    }

    // MARK: Counts
    /// An array's size is a number key, in the key list with its summary, and nothing else with `@` is.
    func testCountsAreNumberKeys() {
        XCTAssertGreaterThan(counts.count, 20)
        XCTAssertTrue(counts.contains("event.exec.args.@count"))
        for count in counts {
            XCTAssertEqual(PredicateBuilderRow.kind(of: count), .number, count)
            XCTAssertFalse(PredicateBuilderRow.comparesWithAny(count), count)
            let choice = choice(count)
            XCTAssertEqual(choice?.kind, "number", count)
            XCTAssertEqual(choice?.summary, "How many items " + count.split(separator: ".").dropLast().last!
                           + " has", count)
        }
        XCTAssertEqual(choice("event.exec.args.@count")?.summary, "How many items args has")
        for key in ["event.exec.args.@sum", "event.exec.args.@avg", "event.exec.@count", "process.pid.@count",
                    "event.exec.args.@count.@count", "@count", "event.exec.args.count"] {
            XCTAssertNil(PredicateBuilderRow.kind(of: key), key)
            XCTAssertFalse(KeyPathChoices.all.contains(key), key)
        }
    }

    /// A count compared with a number shows in the builder and reads back as it was, in a group and with other rows.
    func testCountRoundTrips() throws {
        for text in ["event.exec.args.@count > 0", "event.exec.args.@count == 3", "NOT event.exec.env.@count >= 2",
                     "event.exec.args.@count != nil",
                     "event.exec != nil AND event.exec.args.@count < 4 AND process.ppid == 1",
                     "process.ppid == 1 OR (event.exec.args.@count > 0 AND event.exec.env.@count > 1)"] {
            let shown = try builderRoundTrip(text)
            XCTAssertEqual(shown.shown, shown.parsed, text)
            XCTAssertNil(problem(text), text)
        }
        let first = try XCTUnwrap(PredicateBuilder.rowViews(in: builderRoundTrip("event.exec.args.@count > 0").editor)
            .first)
        XCTAssertEqual(first.row.kind, .number)
        XCTAssertEqual(first.row.value, .text("0"))
        XCTAssertFalse(first.row.isAny)
    }

    /// A count row never writes `ANY`, whichever key it was changed from or to.
    func testACountRowNeverWritesAny() throws {
        var row = PredicateBuilderRow.blank
        row.setKey("event.exec.args", event: nil)
        XCTAssertTrue(row.isAny)
        row.setKey("event.exec.args.@count", event: nil)
        XCTAssertFalse(row.isAny)
        row.setTyped(.text("1"))
        XCTAssertFalse(PredicateBuilder.text(of: row.predicate).contains("ANY"))
        XCTAssertEqual(PredicateBuilder.text(of: row.predicate), "event.exec.args.@count == 1")
        for count in counts {
            var row = PredicateBuilderRow.blank
            row.setKey("event.exec.args", event: nil)
            row.setKey(count, event: nil)
            row.setTyped(.text("2"))
            let predicate = try XCTUnwrap(row.predicate as? NSComparisonPredicate)
            XCTAssertEqual(predicate.comparisonPredicateModifier, .direct, count)
        }
    }

    /// Each count the key list offers is one the Security Extension compiles, compared with a number and with
    /// another count.
    func testEveryCountCompiles() throws {
        for count in counts {
            XCTAssertNil(problem("\(count) > 0"), count)
            XCTAssertNil(problem("\(count) == event.exec.args.@count"), count)
            XCTAssertNil(PredicateBuilder.refusal(of: try indicatorPredicate("\(count) == 0")), count)
        }
    }

    /// The counts the builder can't show: the other aggregates, a count of what isn't an array, and a count inside an
    /// array of objects, which the Security Extension doesn't read either.
    func testRefusedCounts() throws {
        let refused: [(text: String, reason: String)] = [
            ("event.exec.args.@sum > 2", "The builder can't show @sum."),
            ("event.exec.args.@avg > 2", "The builder can't show @avg."),
            ("event.exec.args.@max > 2", "The builder can't show @max."),
            ("process.pid.@count > 2", "The builder can't show @count."),
            ("event.exec.@count > 2", "The builder can't show @count."),
            ("event.exec.args.@count.@count > 2", "The builder can't show @count."),
        ]
        for (text, reason) in refused {
            guard case .failure(let refusal) = PredicateBuilder.read(text) else {
                XCTFail("The builder took \(text)")
                continue
            }
            XCTAssertEqual(refusal.description, reason, text)
        }
    }

    /// Counts are in the builder row's key list and not in a step's link's or a threshold's, which hold a key of the
    /// record that has one value.
    func testCountsAreOnlyInTheRowsList() throws {
        let row = KeyPathChoices.sections("exec.args", scope: KeyPathChoices.Scope()).flatMap(\.choices).map(\.path)
        XCTAssertTrue(row.contains("event.exec.args.@count"))
        let input = KeyPathInput(label: "Key path")
        XCTAssertFalse(input.completer.choices.scope.counts)
        for typed in ["", "@count", "args", "event.exec"] {
            input.completer.choices.typed = typed
            XCTAssertFalse(input.completer.choices.matches.contains { $0.hasSuffix("." + RecordSchema.count) }, typed)
        }
        let editor = try builderRoundTrip("event.exec.args.@count > 0").editor
        let view = try XCTUnwrap(PredicateBuilder.rowViews(in: editor).first)
        XCTAssertTrue(view.keys.scope.counts)
    }
}
