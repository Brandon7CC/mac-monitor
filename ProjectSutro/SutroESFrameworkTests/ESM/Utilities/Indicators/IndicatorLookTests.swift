//
//  IndicatorLookTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/11/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - A look from another indicator
/// Pins which indicator a new one started from an event takes its look from, what it takes, and how the editor's
/// header says where it came from.
final class IndicatorLookTests: XCTestCase {
    /// - Parameters:
    ///   - name: Its name.
    ///   - severity: Its severity.
    ///   - isEnabled: Is it on?
    /// - Returns: An indicator with a look of its own.
    private func indicator(_ name: String, _ severity: IndicatorSeverity, isEnabled: Bool = true) -> Indicator {
        var indicator = Indicator(name: name, description: "About \(name).", symbol: "arrow.down.circle",
                                  color: .blue, rule: .event("event.exec != nil"), tables: .dot,
                                  tactic: .commandAndControl, severity: severity)
        indicator.technique = "T1105"
        indicator.isEnabled = isEnabled
        return indicator
    }

    func testTheSourceIsTheHighestSeverityThenTheFirstByName() {
        let low = indicator("Archive", .low), bravo = indicator("Bravo", .high), alpha = indicator("alpha", .high)
        let off = indicator("Aardvark", .high, isEnabled: false)
        XCTAssertEqual(Indicator.lookSource(among: [low, bravo, off, alpha])?.name, "alpha")
        XCTAssertEqual(Indicator.lookSource(among: [low])?.name, "Archive")
        XCTAssertNil(Indicator.lookSource(among: [off]))
        XCTAssertNil(Indicator.lookSource(among: []))
    }

    func testTakingALookCopiesFourFieldsOnly() {
        let source = indicator("Download tool", .high)
        var new = Indicator.new()
        let before = new
        new.takeLook(from: source)
        XCTAssertEqual([new.symbol, new.technique], [source.symbol, source.technique])
        XCTAssertEqual(new.color, source.color)
        XCTAssertEqual(new.tactic, source.tactic)
        XCTAssertFalse(new.hasNewLook)
        XCTAssertEqual([new.name, new.description], [before.name, before.description])
        XCTAssertEqual(new.severity, before.severity)
        XCTAssertEqual(new.rule, before.rule)
        XCTAssertEqual(new.id, before.id)
        XCTAssertEqual(new.tableMarks, before.tableMarks)
    }

    func testTheNoteSaysWhereTheLookCameFrom() {
        let source = indicator("Download tool", .high)
        XCTAssertEqual(Indicator.lookNote(from: source, events: 1),
                       "Symbol, color and ATT&CK come from Download tool, which this event also matches.")
        XCTAssertEqual(Indicator.lookNote(from: source, events: 2),
                       "Symbol, color and ATT&CK come from Download tool, which the last event also matches.")
    }
}
