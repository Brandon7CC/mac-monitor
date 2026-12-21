//
//  RecordSchemaNilTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/16/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Keys that can be nil
/// Pins what ``RecordSchema/canBeNil(_:event:)`` reads of the telemetry schema: a key is `nil` when it's left out of
/// the record or null in it, and a key below one that can be is `nil` too. An event's keys count the event as present
/// only when it's the event the predicate is about.
final class RecordSchemaNilTests: XCTestCase {
    /// A key the schema requires and doesn't let be null is never `nil`, once its event is the one picked.
    func testARequiredKeyIsNeverNil() {
        XCTAssertFalse(RecordSchema.canBeNil("process.pid", event: nil))
        XCTAssertFalse(RecordSchema.canBeNil("process.pid", event: "exec"))
        XCTAssertFalse(RecordSchema.canBeNil("process.executable.path", event: nil))
        XCTAssertFalse(RecordSchema.canBeNil("event.exec.command_line", event: "exec"))
        XCTAssertFalse(RecordSchema.canBeNil("event.exec.target.pid", event: "exec"))
        XCTAssertFalse(RecordSchema.canBeNil("event.exec.args", event: "exec"))
    }

    /// A key under an event's object is missing from a record of any other event, so any event and another event
    /// than the key's both leave it able to be `nil`.
    func testAnEventsKeysAreMissingFromOtherEvents() {
        XCTAssertTrue(RecordSchema.canBeNil("event.exec.command_line", event: nil))
        XCTAssertTrue(RecordSchema.canBeNil("event.exec.command_line", event: "close"))
        XCTAssertTrue(RecordSchema.canBeNil("event.exec.target.pid", event: nil))
    }

    /// A key the schema lets be null, or doesn't require, can be `nil` with its event picked.
    func testAnOptionalOrNullableKeyCanBeNil() {
        XCTAssertTrue(RecordSchema.canBeNil("process.signing_id", event: "exec"))
        XCTAssertTrue(RecordSchema.canBeNil("process.team_id", event: nil))
        XCTAssertTrue(RecordSchema.canBeNil("process.euid_human", event: "exec"))
        XCTAssertTrue(RecordSchema.canBeNil("event.exec.executable_age_ms", event: "exec"))
        XCTAssertTrue(RecordSchema.canBeNil("event.exec.dyld_exec_path", event: "exec"))
    }

    /// A key below an object that can be null or missing is `nil` when the object is.
    func testAKeyBelowANullObjectCanBeNil() {
        XCTAssertNotEqual(RecordSchema.lookup("thread.thread_id"), .absent)
        XCTAssertTrue(RecordSchema.canBeNil("thread.thread_id", event: "exec"))
        XCTAssertTrue(RecordSchema.canBeNil("event.exec.script.path", event: "exec"))
    }

    /// An array's size is a number the record always has.
    func testACountIsNeverNil() {
        for count in ["event.exec.args.@count", "event.exec.env.@count", "event.exec.ancestor_keys.@count"] {
            XCTAssertEqual(RecordSchema.lookup(count), .kind(.number), count)
            XCTAssertFalse(RecordSchema.canBeNil(count, event: nil), count)
            XCTAssertFalse(RecordSchema.canBeNil(count, event: "exec"), count)
        }
    }

    /// A key path the schema doesn't have can't be told, so it can be `nil`.
    func testAKeyTheSchemaDoesNotHaveCanBeNil() {
        XCTAssertTrue(RecordSchema.canBeNil("someone.own_key", event: "exec"))
        XCTAssertTrue(RecordSchema.canBeNil("", event: nil))
    }

    // MARK: What the shipping indicators check for nil
    /// - Parameter indicator: One of the linked pack's.
    /// - Returns: The predicates its rule is made of: the rule's own, each of a sequence's steps and a threshold's.
    private func predicates(of indicator: Indicator) -> [String] {
        switch indicator.expandedRule ?? indicator.rule {
        case .event(let text): [text]
        case .sequence(let sequence): sequence.steps.map(\.predicate)
        case .threshold(let threshold): [threshold.predicate]
        }
    }

    /// - Parameter predicate: A predicate.
    /// - Returns: Its comparisons, at any depth.
    private func comparisons(in predicate: NSPredicate) -> [NSComparisonPredicate] {
        if let compound = predicate as? NSCompoundPredicate {
            return compound.subpredicates.compactMap { $0 as? NSPredicate }.flatMap(comparisons(in:))
        }
        return (predicate as? NSComparisonPredicate).map { [$0] } ?? []
    }

    /// Every key a linked indicator compares with `nil`, but an event's payload that names its event, can be `nil`
    /// by the schema, for the event the indicator's predicate is about. If the schema called one required, the
    /// builder would hide the operator an indicator that ships uses.
    func testTheLinkedPackNilChecksCanBeNil() throws {
        var checked = 0
        for indicator in LinkedIndicatorPack.pack.indicators {
            for text in predicates(of: indicator) {
                let predicate = try XCTUnwrap(try? PredicateBridge.predicate(
                    withFormat: PredicateText.comparingBooleans(text)), "\(indicator.name): \(text)")
                let event = KeyPathChoices.event(in: predicate)
                for comparison in comparisons(in: predicate) where [.equalTo, .notEqualTo].contains(
                    comparison.predicateOperatorType) {
                    let right = comparison.rightExpression
                    guard right.expressionType == .constantValue, right.constantValue == nil,
                          let key = comparison.leftExpression.namedKeyPath,
                          PredicateEventTypes.payloads[key] == nil else { continue }
                    XCTAssertEqual(comparison.comparisonPredicateModifier, .direct, "\(indicator.name): \(key)")
                    XCTAssertTrue(RecordSchema.canBeNil(key, event: event),
                                  "\(indicator.name): \(key) (\(event ?? "any"))")
                    checked += 1
                }
            }
        }
        XCTAssertGreaterThan(checked, 3)
    }

    /// The compiler takes an array's size compared with `nil`. The builder doesn't offer it, by decision, since a size
    /// is compared as a number.
    func testTheCompilerTakesACountComparedWithNil() {
        let problem = IndicatorCompiler.problem(with: "event.exec != nil AND event.exec.args.@count == nil")
        XCTAssertNil(problem.map { "\($0)" })
    }
}
