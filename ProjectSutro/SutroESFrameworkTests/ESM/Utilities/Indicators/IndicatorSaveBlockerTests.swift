//
//  IndicatorSaveBlockerTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/10/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Why Save is off
/// Pins the reason the indicator editor gives beside a Save it turned off: a missing name first, then the rule's
/// problem, then a rule the Security Extension refuses, and none when Save may keep it.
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
}
