//
//  IndicatorTemplateBlankTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/11/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - A template's blanks
/// Pins what a blank is, a string that's only a lowercase name in angle brackets that a common shape uses, where
/// they're found, and where the reason to fill one comes among Save's reasons.
final class IndicatorTemplateBlankTests: XCTestCase {
    func testOnlyALowercaseNameInBracketsIsABlank() {
        XCTAssertEqual(ownIndicator("Mine", #"target_path == "<folder>""#).templateBlanks, ["folder"])
        XCTAssertEqual(ownIndicator("Mine", #"target_path == '<parent program name>'"#).templateBlanks,
                       ["parent program name"])
        for text in [#""<Folder>""#, #""x<folder>""#, #""<>""#, #""<folder>x""#, #""< folder>""#] {
            XCTAssertEqual(ownIndicator("Mine", "target_path == \(text)").templateBlanks, [], text)
        }
        XCTAssertEqual(ownIndicator("Mine", "target_path == folder").templateBlanks, [], "A key path isn't a blank")
    }

    func testBlanksInASequenceAndAThresholdAreFound() {
        var indicator = ownIndicator("Mine", "")
        indicator.rule = .sequence(IndicatorSequence(order: .ordered, within: 60, steps: [
            IndicatorSequence.Step(name: "one", predicate: "event.exec != nil"),
            IndicatorSequence.Step(name: "two", predicate: #"event.open != nil AND target_path == "<host>""#),
        ]))
        XCTAssertEqual(indicator.templateBlanks, ["host"])
        indicator.rule = .threshold(IndicatorThreshold(predicate: #"target_path BEGINSWITH "<folder>""#, matches: 5,
                                                       within: 60))
        XCTAssertEqual(indicator.templateBlanks, ["folder"])
    }

    func testRepeatsAreListedOnceInOrder() {
        let indicator = ownIndicator("Mine", #"process.executable.name == "<program name>" "#
                                     + #"AND target_path == "<folder>" AND event.exec.target.executable.name == "#
                                     + #""<program name>""#)
        XCTAssertEqual(indicator.templateBlanks, ["program name", "folder"])
    }

    /// A bracketed value no common shape uses, as in an indicator of the user's, is a value like any other.
    func testOnlyTheShapesBlankNamesCount() {
        XCTAssertEqual(IndicatorTemplate.blankNames, ["folder", "parent program name", "program name", "host"])
        for value in ["<script>", "<unknown>"] {
            let indicator = ownIndicator("Mine", #"process.command_line CONTAINS "\#(value)""#)
            XCTAssertEqual(indicator.templateBlanks, [], value)
            XCTAssertNil(indicator.saveBlocker(problem: nil, sensorBlocks: false), value)
        }
    }

    func testTheBlankReasonComesAfterNameAndConditionAndBeforeTheProblem() {
        var indicator = ownIndicator("Mine", #"target_path BEGINSWITH "<folder>""#)
        XCTAssertEqual(indicator.saveBlocker(problem: "The rule is wrong.", sensorBlocks: true),
                       "Fill in the folder to save it.")
        indicator.name = ""
        XCTAssertEqual(indicator.saveBlocker(problem: nil, sensorBlocks: false), "Name the indicator to save it.")
        indicator.name = "Mine"
        indicator.rule = .event(#"target_path BEGINSWITH "/Users/Shared/""#)
        XCTAssertEqual(indicator.saveBlocker(problem: "The rule is wrong.", sensorBlocks: false), "The rule is wrong.")
    }
}
