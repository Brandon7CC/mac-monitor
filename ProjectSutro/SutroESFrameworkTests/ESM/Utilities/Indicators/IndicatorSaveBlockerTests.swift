//
//  IndicatorSaveBlockerTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/10/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Why Save is off
/// Pins the reason the indicator editor gives beside a Save it turned off: a missing name and a missing condition
/// first, then the rule's problem, then a rule the Security Extension refuses, and none when Save may keep it.
final class IndicatorSaveBlockerTests: XCTestCase {
    /// Each of Save's three reasons, in order, and none for an indicator Save may keep.
    func testTheFirstReasonSaveIsOff() {
        let named = ownIndicator("Mine", "event.exec != nil")
        XCTAssertNil(named.saveBlocker(problem: nil, sensorBlocks: false))
        XCTAssertEqual(named.saveBlocker(problem: nil, sensorBlocks: true),
                       "The Security Extension can't run this rule.")
        XCTAssertEqual(named.saveBlocker(problem: "Its name is too long.", sensorBlocks: true),
                       "Its name is too long.", "The rule's problem comes before the Security Extension's")
        let unnamed = ownIndicator("  ", "event.exec != nil")
        XCTAssertEqual(unnamed.saveBlocker(problem: "Its name is too long.", sensorBlocks: true),
                       "Name the indicator to save it.", "A name of spaces is no name, and comes first")
    }

    /// A new indicator has neither a name nor a condition. A predicate of white space is no condition, a sequence
    /// with one written step has one, and a threshold with an empty predicate has none.
    func testNoConditionComesAfterTheName() {
        var indicator = Indicator.new()
        XCTAssertFalse(indicator.hasCondition)
        XCTAssertEqual(indicator.saveBlocker(problem: "The predicate is empty.", sensorBlocks: true),
                       "Name it and add a condition to save it.")
        indicator.name = "Mine"
        XCTAssertEqual(indicator.saveBlocker(problem: "The predicate is empty.", sensorBlocks: false),
                       "Add a condition to save it.")
        indicator.rule = .event(" \n\t\n ")
        XCTAssertFalse(indicator.hasCondition)
        XCTAssertEqual(indicator.saveBlocker(problem: nil, sensorBlocks: false), "Add a condition to save it.")

        let steps = [IndicatorSequence.Step(name: "step_1", predicate: "event.exec != nil"),
                     IndicatorSequence.Step(name: "step_2", predicate: "")]
        indicator.rule = .sequence(IndicatorSequence(order: .ordered, within: 60, by: [], atLeast: 2, steps: steps))
        XCTAssertTrue(indicator.hasCondition)
        XCTAssertEqual(indicator.saveBlocker(problem: "The step step_2: The predicate is empty.", sensorBlocks: false),
                       "The step step_2: The predicate is empty.")

        indicator.rule = .threshold(IndicatorThreshold(predicate: "", matches: 10, within: 60, by: []))
        XCTAssertFalse(indicator.hasCondition)
        XCTAssertEqual(indicator.saveBlocker(problem: "The predicate is empty.", sensorBlocks: false),
                       "Add a condition to save it.")
    }
}
