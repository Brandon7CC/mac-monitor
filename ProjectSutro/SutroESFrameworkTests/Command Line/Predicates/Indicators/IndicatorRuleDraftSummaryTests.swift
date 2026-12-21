//
//  IndicatorRuleDraftSummaryTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/10/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Summary
/// Pins the rule in a plain sentence, as the editor says it under the Rule card: the steps in order or how many in any
/// order, the window as its field shows it, what the events share by its named choice, and a threshold's count and
/// quiet time.
final class IndicatorRuleDraftSummaryTests: XCTestCase {
    private let exec = IndicatorRuleDraftTests.exec

    /// - Parameters:
    ///   - names: Each step's name.
    ///   - order: Whether the steps must match in their order.
    ///   - within: The window, in seconds.
    ///   - by: What every step's event shares.
    ///   - atLeast: How many steps must match.
    /// - Returns: A draft of that sequence.
    private func sequence(_ names: [String], order: IndicatorSequence.Order = .ordered, within: Int = 60,
                          by: [String] = IndicatorRuleDraftTests.process, atLeast: Int? = nil) -> IndicatorRuleDraft {
        let steps = names.map { IndicatorSequence.Step(name: $0, predicate: exec, join: []) }
        return IndicatorRuleDraft(.sequence(IndicatorSequence(order: order, within: within, by: by,
                                                              atLeast: atLeast ?? names.count, steps: steps)))
    }

    /// A rule on one event tags each event that matches.
    func testOneEvent() {
        XCTAssertEqual(IndicatorRuleDraft(.event(exec)).plainSummary, "Tags each event that matches.")
    }

    /// An ordered sequence names its steps joined by "then", and an unordered one how many of them.
    func testSequences() {
        XCTAssertEqual(sequence(["step_1", "step_2"]).plainSummary,
                       "Tags the event that completes step_1 then step_2 within 1 minute, all in one process.")
        XCTAssertEqual(sequence(["step_1", "step_2", "step_3"], order: .unordered, within: 300, atLeast: 2)
            .plainSummary, "Tags any 2 of step_1, step_2, step_3, in any order, within 5 minutes, all in one process.")
        XCTAssertEqual(sequence(["a", "b"], order: .unordered, within: 90, by: ["process.session_id"]).plainSummary,
                       "Tags all of a, b, in any order, within 90 seconds, all in one session.")
        XCTAssertEqual(sequence(["a", "b"], by: ["process.ppid"]).plainSummary,
                       "Tags the event that completes a then b within 1 minute, all with the same process.ppid.")
        XCTAssertEqual(sequence(["a", "b"], within: 7_200, by: []).plainSummary,
                       "Tags the event that completes a then b within 2 hours, each step linked to an earlier one.")
    }

    /// A step without a name is called Step and its place, and the window reads in the unit its field shows.
    func testUnnamedStepsAndTheUnitShown() throws {
        var draft = sequence(["a", "b"])
        draft[step: draft.steps[1].id].name = ""
        draft.sequenceWithin = IndicatorWindow(amount: 60, unit: .seconds)
        XCTAssertEqual(draft.plainSummary,
                       "Tags the event that completes a then Step 2 within 60 seconds, all in one process.")
        XCTAssertEqual(draft.title(of: draft.steps[1].id), "Step 2")
    }

    /// A threshold names the match that tags, what it counts per, and how long it then stays quiet.
    func testThresholds() {
        var draft = IndicatorRuleDraft(.threshold(IndicatorThreshold(
            predicate: exec, matches: 10, within: 60, by: IndicatorRuleDraftTests.process, suppress: 300)))
        XCTAssertEqual(draft.plainSummary,
                       "Tags the 10th matching event within 1 minute from one process, then stays quiet for 5 minutes.")
        draft.suppresses = false
        draft[scope: .threshold] = .any
        draft.threshold.matches = 2
        XCTAssertEqual(draft.plainSummary, "Tags the 2nd matching event within 1 minute on this Mac.")
        draft[scope: .threshold] = .custom
        XCTAssertEqual(draft.plainSummary, "Tags the 2nd matching event within 1 minute on this Mac.")
        draft.addKey("process.ppid", to: .threshold)
        draft.addKey("process.signing_id", to: .threshold)
        draft.addKey("process.team_id", to: .threshold)
        XCTAssertEqual(draft.plainSummary, "Tags the 2nd matching event within 1 minute with the same process.ppid, "
                       + "process.signing_id and process.team_id.")
    }

    /// English ordinals, the teens included.
    func testOrdinals() {
        let cases = [1: "1st", 2: "2nd", 3: "3rd", 4: "4th", 11: "11th", 12: "12th", 13: "13th", 21: "21st",
                     22: "22nd", 101: "101st", 111: "111th"]
        for (number, ordinal) in cases { XCTAssertEqual(IndicatorRuleDraft.ordinal(number), ordinal) }
    }
}
