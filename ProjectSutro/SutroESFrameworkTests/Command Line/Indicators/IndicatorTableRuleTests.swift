//
//  IndicatorTableRuleTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - A rule, as show writes it
/// Pins the rows `macmonitor indicators show` writes for each kind of rule: a predicate's one, a sequence's head and
/// a row for each step, and a threshold's count, window and keys, then its predicate.
final class IndicatorTableRuleTests: XCTestCase {
    /// A threshold shows a Threshold row, its summary, and a Predicate row, its predicate, after the description.
    func testShowWritesAThreshold() throws {
        let indicator = try JSONDecoder().decode(Indicator.self, from: Data(IndicatorThresholdTests.packEntry.utf8))
        let threshold = try XCTUnwrap(indicator.threshold)
        let details = IndicatorTable.details([indicator], problems: [])
        XCTAssertTrue(details.hasSuffix("""
              Description    \(indicator.description)
              Threshold      10 matches within 1 minute, counted by process.audit_token.pid, \
            process.audit_token.pidversion, suppressed for 1 hour after a tag
              Predicate      \(threshold.predicate)

            """), details)
        XCTAssertFalse(details.contains("Sequence"), details)
    }

    /// A sequence shows its head, then a row for each step, and a rule on one event its one Predicate row.
    func testShowWritesASequenceAndAnEvent() throws {
        let sequence = try JSONDecoder().decode(Indicator.self, from: Data(IndicatorSequenceTests.packEntry.utf8))
        let details = IndicatorTable.details([sequence], problems: [])
        XCTAssertTrue(details.contains("\n  Sequence          ordered within 5s\n  Step write        "), details)
        XCTAssertTrue(details.contains("\n  Step executable   "), details)
        XCTAssertFalse(details.contains("Predicate"), details)
        let event = Indicator(name: "Curl", description: "", symbol: "star", color: .red,
                              predicate: IndicatorCommandLineTests.curl)
        XCTAssertTrue(IndicatorTable.details([event], problems: [])
            .hasSuffix("\n  Predicate      \(IndicatorCommandLineTests.curl)\n"))
    }
}
