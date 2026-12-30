//
//  IndicatorWindowTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Windows
/// Pins the editor's Within fields: a window shown in the largest unit that holds it whole, or in the unit a field
/// shows while that unit holds it whole, and back to seconds, kept within a sequence's and a threshold's limits.
final class IndicatorWindowTests: XCTestCase {
    /// A window is shown in hours, else minutes, else seconds, whichever holds it whole.
    func testAWindowShowsInTheLargestWholeUnit() {
        let cases: [(Int, Int, IndicatorWindow.Unit, String)] = [
            (1, 1, .seconds, "1 second"), (5, 5, .seconds, "5 seconds"), (60, 1, .minutes, "1 minute"),
            (90, 90, .seconds, "90 seconds"), (3_600, 1, .hours, "1 hour"), (5_400, 90, .minutes, "90 minutes"),
            (86_400, 24, .hours, "24 hours"), (0, 0, .seconds, "0 seconds"), (-60, -1, .minutes, "-1 minutes"),
        ]
        for (seconds, amount, unit, text) in cases {
            let window = IndicatorWindow(seconds: seconds)
            XCTAssertEqual(window, IndicatorWindow(amount: amount, unit: unit), "\(seconds)")
            XCTAssertEqual(window.text, text)
            XCTAssertEqual(IndicatorThreshold.duration(seconds), text)
            XCTAssertEqual(window.seconds(within: Int.min...Int.max), seconds)
        }
    }

    /// A window stays in the unit a field shows while that unit holds it whole, else it's shown in the largest unit
    /// that does.
    func testAWindowStaysInAUnitThatHoldsItWhole() {
        let cases: [(Int, IndicatorWindow.Unit?, Int, IndicatorWindow.Unit)] = [
            (60, .seconds, 60, .seconds), (3_600, .minutes, 60, .minutes), (86_400, .seconds, 86_400, .seconds),
            (90, .minutes, 90, .seconds), (5_400, .hours, 90, .minutes), (7_200, nil, 2, .hours),
        ]
        for (seconds, shown, amount, unit) in cases {
            XCTAssertEqual(IndicatorWindow(seconds: seconds, in: shown), IndicatorWindow(amount: amount, unit: unit))
        }
    }

    /// Back in seconds, a window is kept within the limits, whatever was typed, with no overflow.
    func testAWindowIsKeptWithinItsLimits() {
        let limits = IndicatorSequence.Limits.within
        XCTAssertEqual(IndicatorWindow(amount: 25, unit: .hours).seconds(within: limits), 86_400)
        XCTAssertEqual(IndicatorWindow(amount: 0, unit: .minutes).seconds(within: limits), 1)
        XCTAssertEqual(IndicatorWindow(amount: -3, unit: .seconds).seconds(within: limits), 1)
        XCTAssertEqual(IndicatorWindow(amount: .max, unit: .hours).seconds(within: limits), 86_400)
        XCTAssertEqual(IndicatorWindow(amount: .min, unit: .hours).seconds(within: limits), 1)
        XCTAssertEqual(IndicatorWindow(amount: 90, unit: .minutes).seconds(within: limits), 5_400)
        XCTAssertEqual(IndicatorWindow.amounts(of: .seconds, within: limits), 1...86_400)
        XCTAssertEqual(IndicatorWindow.amounts(of: .minutes, within: limits), 1...1_440)
        XCTAssertEqual(IndicatorWindow.amounts(of: .hours, within: limits), 1...24)
        XCTAssertEqual(IndicatorWindow.amounts(of: .hours, within: 1...30), 1...1)
    }

    /// The draft's Within fields read a sequence's and a threshold's window, and write each within its own limits.
    /// A new unit keeps the number typed.
    func testTheDraftsWithinFields() throws {
        var draft = IndicatorRuleDraft(try IndicatorRuleDraftTests.packThreshold())
        XCTAssertEqual(draft.thresholdWithin, IndicatorWindow(amount: 1, unit: .minutes))
        draft.thresholdWithin.amount = 90
        XCTAssertEqual(draft.threshold.within, 5_400)
        draft.thresholdWithin.unit = .seconds
        XCTAssertEqual(draft.threshold.within, 90)
        draft.thresholdWithin.unit = .hours
        XCTAssertEqual(draft.threshold.within, IndicatorThreshold.Limits.within.upperBound)
        XCTAssertEqual(draft.thresholdWithin, IndicatorWindow(amount: 24, unit: .hours))

        XCTAssertEqual(draft.sequenceWithin, IndicatorWindow(amount: 1, unit: .minutes))
        draft.sequenceWithin = IndicatorWindow(amount: 0, unit: .seconds)
        XCTAssertEqual(draft.sequence.within, IndicatorSequence.Limits.within.lowerBound)
    }

    /// A number typed in Within stays in the unit shown, written twice a keystroke as a text field writes it, and the
    /// stepper goes one unit at a time, 59, 60 and 61 seconds. Only the popup changes the unit. A window worked out
    /// again from its seconds read 60 seconds back as 1 minute, so the 60 still in the field went in as minutes.
    func testANumberTypedInWithinStaysInItsUnit() {
        let windows: [(WritableKeyPath<IndicatorRuleDraft, IndicatorWindow>, KeyPath<IndicatorRuleDraft, Int>)] = [
            (\.sequenceWithin, \.sequence.within), (\.thresholdWithin, \.threshold.within),
        ]
        for (window, seconds) in windows {
            var draft = IndicatorRuleDraft(.event(IndicatorRuleDraftTests.open))
            for (unit, typed) in [(IndicatorWindow.Unit.seconds, [6, 60, 600, 3_601]), (.minutes, [6, 60, 120])] {
                draft[keyPath: window].unit = unit
                for amount in typed {
                    for _ in 1...2 { draft[keyPath: window].amount = amount }
                    XCTAssertEqual(draft[keyPath: window], IndicatorWindow(amount: amount, unit: unit))
                    XCTAssertEqual(draft[keyPath: seconds], amount * unit.rawValue)
                }
            }
            draft[keyPath: window] = IndicatorWindow(amount: 59, unit: .seconds)
            for amount in 60...61 {
                draft[keyPath: window].amount += 1
                XCTAssertEqual(draft[keyPath: window], IndicatorWindow(amount: amount, unit: .seconds))
            }
        }
    }

    /// Opening a rule, or seeding a kind again, shows its window in the largest unit that holds it whole, and a
    /// window written outside the field, in seconds the unit shown doesn't hold whole, is shown in one that does.
    func testAnOpenedOrSeededWindowShowsInTheLargestWholeUnit() throws {
        var draft = IndicatorRuleDraft(.event(IndicatorRuleDraftTests.open))
        draft.select(.threshold, runs: IndicatorRuleDraftTests.runsAll)
        draft.thresholdWithin = IndicatorWindow(amount: 60, unit: .seconds)
        XCTAssertEqual(draft.thresholdWithin, IndicatorWindow(amount: 60, unit: .seconds))
        draft.select(.event, runs: IndicatorRuleDraftTests.runsAll)
        draft.select(.threshold, runs: IndicatorRuleDraftTests.runsAll)
        XCTAssertEqual(draft.thresholdWithin, IndicatorWindow(amount: 1, unit: .minutes))
        draft.threshold.within = 90
        XCTAssertEqual(draft.thresholdWithin, IndicatorWindow(amount: 90, unit: .seconds))

        let opened = IndicatorRuleDraft(.threshold(IndicatorThreshold(predicate: IndicatorRuleDraftTests.open,
                                                                       matches: 5, within: 7_200)))
        XCTAssertEqual(opened.thresholdWithin, IndicatorWindow(amount: 2, unit: .hours))
    }

    /// The Suppress box turns a threshold's suppression on and off. Its field keeps its seconds while the box is off,
    /// writing them to the threshold only while it's on, and keeps them within a threshold's limits. A new threshold
    /// starts with the box off and 5 minutes in the field.
    func testTheSuppressBoxAndField() throws {
        var draft = IndicatorRuleDraft(try IndicatorRuleDraftTests.packThreshold())
        XCTAssertTrue(draft.suppresses)
        XCTAssertEqual(draft.thresholdSuppress, IndicatorWindow(amount: 1, unit: .hours))
        draft.suppresses = false
        XCTAssertNil(draft.threshold.suppress)
        XCTAssertEqual(draft.thresholdSuppress, IndicatorWindow(amount: 1, unit: .hours))
        draft.thresholdSuppress.amount = 2
        XCTAssertNil(draft.threshold.suppress)
        XCTAssertEqual(draft.thresholdSuppress, IndicatorWindow(amount: 2, unit: .hours))
        draft.suppresses = true
        XCTAssertEqual(draft.threshold.suppress, 7_200)
        draft.thresholdSuppress.unit = .seconds
        XCTAssertEqual(draft.threshold.suppress, 2)
        for _ in 1...2 { draft.thresholdSuppress.amount = 60 }
        XCTAssertEqual(draft.thresholdSuppress, IndicatorWindow(amount: 60, unit: .seconds))
        XCTAssertEqual(draft.threshold.suppress, 60)
        draft.thresholdSuppress = IndicatorWindow(amount: 0, unit: .seconds)
        XCTAssertEqual(draft.threshold.suppress, IndicatorThreshold.Limits.suppress.lowerBound)
        draft.thresholdSuppress = IndicatorWindow(amount: 25, unit: .hours)
        XCTAssertEqual(draft.threshold.suppress, IndicatorThreshold.Limits.suppress.upperBound)

        var new = IndicatorRuleDraft(.event(IndicatorRuleDraftTests.open))
        new.select(.threshold, runs: IndicatorRuleDraftTests.runsAll)
        XCTAssertFalse(new.suppresses)
        XCTAssertEqual(new.thresholdSuppress, IndicatorWindow(amount: 5, unit: .minutes))
        new.suppresses = true
        XCTAssertEqual(new.threshold.suppress, 300)
        XCTAssertNil(new.threshold.problem)
    }

    /// A unit's name, for one and for any other count.
    func testUnitNames() {
        XCTAssertEqual(IndicatorWindow.Unit.allCases.map { $0.name(for: 1) }, ["second", "minute", "hour"])
        XCTAssertEqual(IndicatorWindow.Unit.allCases.map { $0.name(for: 2) }, ["seconds", "minutes", "hours"])
    }
}
