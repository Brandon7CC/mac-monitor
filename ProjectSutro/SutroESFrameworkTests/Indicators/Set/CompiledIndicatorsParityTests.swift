//
//  CompiledIndicatorsParityTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 11/8/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Parity with Mac Monitor's matching
/// Pins the Security Extension's verdicts to Mac Monitor's: for every event the tests have, ``CompiledIndicators``
/// made from the shipped indicators names the same ones, in the same order, as ``IndicatorMatcher`` does on the event
/// as Mac Monitor stores it. With the Security Extension's scan budget, no event refuses a read or leaves an indicator
/// undetermined.
final class CompiledIndicatorsParityTests: XCTestCase {
    /// Every shipped indicator compiles for the Security Extension.
    func testEveryDefaultCompiles() {
        for indicator in Indicator.defaults {
            XCTAssertNil(indicator.sensorProblem, indicator.name)
        }
        let compiled = CompiledIndicators(Indicator.defaults)
        XCTAssertEqual(compiled.count, Indicator.defaults.count)
        XCTAssertEqual(compiled.problems, [])
    }

    /// The synthetic corpus, the fixtures and the lineage trace.
    func testHitsAreTheMatchersOnTheCorpus() throws {
        let messages = try SyntheticCorpus.records().map(\.message) + allFixtureMessages() + lineageTrace()
        try assertVerdictParity(messages)
    }

    /// Every event the macath harnesses recorded on macOS 27, which make many of the shipped indicators match. Each
    /// shipped indicator but those no recording has an event for matches at least one.
    func testHitsAreTheMatchersOnTheMacathRecordings() throws {
        var matched: [UUID: Int] = [:]
        var events = 0
        for (name, messages) in try macathEvents() {
            try assertVerdictParity(messages, in: name).forEach { matched[$0.key, default: 0] += $0.value }
            events += messages.count
        }
        XCTAssertGreaterThan(events, 1_000)
        XCTAssertGreaterThanOrEqual(matched.count, Indicator.defaults.count / 2, "Few indicators matched any event")
    }

    /// The shipped indicators made distinct and doubled, as a large saved set has them, give the same verdicts: each
    /// indicator's hit after its copy's.
    func testDoubledDefaultsAreTheMatchers() throws {
        let copies = Indicator.eventDefaults.map { indicator -> Indicator in
            var copy = indicator
            copy.id = UUID()
            copy.rule = .event("(\(indicator.predicate!)) AND NOT target_path == \"/nonexistent\"")
            return copy
        }
        let messages = try SyntheticCorpus.records().map(\.message) + lineageTrace()
        try assertVerdictParity(messages, indicators: zip(Indicator.defaults, copies).flatMap { [$0, $1] })
    }
}
