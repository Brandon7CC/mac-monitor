//
//  IndicatorEditorDefaultsTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/11/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Editor defaults
/// Pins what the indicator editor starts a new indicator with, the color swatches it offers, its Details row's summary
/// and a copy to start from.
final class IndicatorEditorDefaultsTests: XCTestCase {
    /// A new indicator has no name and no condition, Medium, the new look, a dot, and the tactic it's given.
    func testANewIndicatorIsEmpty() {
        var indicator = Indicator.new(tactic: .commandAndControl)
        XCTAssertEqual(indicator.rule, .event(""))
        XCTAssertEqual(indicator.name, "")
        XCTAssertEqual(indicator.description, "")
        XCTAssertEqual(indicator.symbol, "exclamationmark.magnifyingglass")
        XCTAssertEqual(indicator.color, .orange)
        XCTAssertEqual(indicator.severity, .medium)
        XCTAssertEqual(indicator.tableMarks, .dot)
        XCTAssertEqual(indicator.tactic, .commandAndControl)
        XCTAssertNil(Indicator.new().tactic)
        XCTAssertFalse(indicator.hasNewLook, "A tactic is part of the look")
        XCTAssertTrue(Indicator.new().hasNewLook)
        indicator = Indicator.new()
        indicator.color = .red
        XCTAssertFalse(indicator.hasNewLook)
    }

    /// The swatches are every color but black and primary, in order. One of those two is kept at the end.
    func testSwatchesLeaveOutBlackAndPrimary() {
        XCTAssertEqual(Indicator.Color.swatches,
                       [.red, .orange, .yellow, .green, .teal, .blue, .indigo, .purple, .pink, .gray])
        XCTAssertEqual(Indicator.Color.swatches(keeping: .black), Indicator.Color.swatches + [.black])
        XCTAssertEqual(Indicator.Color.swatches(keeping: .primary).last, .primary)
        XCTAssertEqual(Indicator.Color.swatches(keeping: .red), Indicator.Color.swatches)
    }

    /// The summary is the severity, the tactic with its technique, and the table marks.
    func testDetailsSummary() {
        var indicator = Indicator.new()
        XCTAssertEqual(indicator.detailsSummary, "Medium · No tactic · Dot")
        indicator.severity = .low
        indicator.tactic = .commandAndControl
        indicator.technique = "T1105"
        indicator.tableMarks = [.dot, .symbol]
        XCTAssertEqual(indicator.detailsSummary, "Low · Command and Control, T1105 · Dot, Symbol")
        indicator.tableMarks = []
        XCTAssertEqual(indicator.detailsSummary, "Low · Command and Control, T1105 · Not in tables")
    }

    /// A copy has a new identity and name, no revision, and is on. Its rule and look are kept.
    func testAStartingCopy() {
        var shipped = Indicator(name: "Download tool", description: "Ran one", symbol: "globe", color: .blue,
                                predicate: "event.exec != nil", tactic: .commandAndControl, technique: "T1105",
                                severity: .high)
        shipped.revision = 3
        shipped.isEnabled = false
        let copy = shipped.startingCopy()
        XCTAssertNotEqual(copy.id, shipped.id)
        XCTAssertEqual(copy.name, "Download tool copy")
        XCTAssertNil(copy.revision)
        XCTAssertTrue(copy.isEnabled)
        XCTAssertEqual(copy.rule, shipped.rule)
        XCTAssertEqual([copy.symbol, copy.description, copy.technique], [shipped.symbol, "Ran one", "T1105"])
        XCTAssertEqual(copy.color, shipped.color)
        XCTAssertEqual(copy.tactic, shipped.tactic)
        XCTAssertEqual(copy.severity, shipped.severity)
    }
}
