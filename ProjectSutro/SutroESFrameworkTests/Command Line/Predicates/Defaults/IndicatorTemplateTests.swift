//
//  IndicatorTemplateTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/11/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Templates
/// Pins the New Indicator sheet's templates: three blanks, one of each kind, and six common shapes, each of which
/// parses, compiles and opens in the editor as written, and can't be saved until its blanks are filled.
final class IndicatorTemplateTests: XCTestCase {
    /// What fills each blank in these tests.
    private static let samples = ["folder": "/Users/Shared/", "parent program name": "zsh", "program name": "curl",
                                  "host": "example.com"]

    private var all: [IndicatorTemplate] { IndicatorTemplate.blanks + IndicatorTemplate.shapes }

    func testIdsAndTitlesAreUnique() {
        XCTAssertEqual(Set(all.map(\.id)).count, all.count)
        XCTAssertEqual(Set(all.map(\.title)).count, all.count)
    }

    func testThreeBlanksOfEachKindAndSixShapes() {
        XCTAssertEqual(IndicatorTemplate.blanks.map(\.kind), [.event, .sequence, .threshold])
        XCTAssertEqual(IndicatorTemplate.shapes.count, 6)
        XCTAssertTrue(IndicatorTemplate.blanks.allSatisfy(\.isBlank))
        XCTAssertFalse(IndicatorTemplate.shapes.contains(where: \.isBlank))
    }

    /// A shape's rule can be used and run as written. A blank's empty predicates are its only problem, which Save
    /// names as a missing condition.
    func testEveryTemplateCompilesExceptBlanksEmptyPredicates() {
        let collections = IndicatorCollections()
        for template in IndicatorTemplate.shapes {
            let indicator = template.indicator()
            XCTAssertNil(indicator.problem(with: collections), template.id)
            XCTAssertNil(indicator.sensorProblem(with: collections), template.id)
        }
        for template in IndicatorTemplate.blanks {
            var indicator = template.indicator()
            indicator.name = "Mine"
            XCTAssertNotNil(indicator.problem(with: collections), template.id)
            XCTAssertFalse(indicator.hasCondition, template.id)
            XCTAssertEqual(indicator.saveBlocker(problem: indicator.problem(with: collections), sensorBlocks: true),
                           "Add a condition to save it.", template.id)
        }
    }

    /// The editor's draft opens each rule unchanged.
    func testTheDraftKeepsEveryRule() {
        for template in all {
            XCTAssertEqual(IndicatorRuleDraft(template.rule).rule, template.rule, template.id)
        }
    }

    func testEveryShapeWaitsForItsBlanks() throws {
        let collections = IndicatorCollections()
        for template in IndicatorTemplate.shapes {
            var indicator = template.indicator()
            indicator.name = "Mine"
            let blanks = indicator.templateBlanks
            let first = try XCTUnwrap(blanks.first, template.id)
            XCTAssertEqual(indicator.saveBlocker(problem: indicator.problem(with: collections), sensorBlocks: false),
                           "Fill in the \(first) to save it.", template.id)
            indicator.rule = filled(indicator.rule, blanks: blanks)
            XCTAssertEqual(indicator.templateBlanks, [], template.id)
            XCTAssertNil(indicator.saveBlocker(problem: indicator.problem(with: collections),
                                               sensorBlocks: indicator.sensorProblem(with: collections) != nil),
                         template.id)
        }
    }

    /// Each predicate of every template, a step's and a threshold's too, opens in the builder, not as text.
    func testEveryPredicateShowsInTheBuilder() {
        for template in all {
            for predicate in template.rule.predicates.map(\.predicate) where !predicate.isEmpty {
                if case .failure(let refusal) = PredicateBuilder.read(predicate) {
                    XCTFail("\(template.id): \(refusal)")
                }
            }
        }
    }

    func testABlankTakesTheTacticAndAShapeHasNone() {
        let tactic = Indicator.Tactic.allCases.first
        for template in IndicatorTemplate.blanks {
            let indicator = template.indicator(tactic: tactic)
            XCTAssertEqual(indicator.tactic, tactic)
            XCTAssertEqual(indicator.symbol, Indicator.newSymbol)
            XCTAssertEqual(indicator.color, Indicator.newColor)
            XCTAssertEqual(indicator.rule, template.rule)
        }
        for template in IndicatorTemplate.shapes {
            let indicator = template.indicator()
            XCTAssertNil(indicator.tactic)
            XCTAssertNil(indicator.technique)
            XCTAssertEqual(indicator.symbol, template.symbol)
            XCTAssertEqual(indicator.color, template.color)
            XCTAssertEqual(indicator.severity, .medium)
            XCTAssertEqual(indicator.name, "")
        }
    }

    /// - Parameters:
    ///   - rule: A template's rule.
    ///   - blanks: Its blanks.
    /// - Returns: The rule with each blank replaced by its sample value.
    private func filled(_ rule: Indicator.Rule, blanks: [String]) -> Indicator.Rule {
        let fill = { (predicate: String) in
            blanks.reduce(predicate) { $0.replacingOccurrences(of: "<\($1)>", with: Self.samples[$1] ?? "x") }
        }
        switch rule {
        case .event(let predicate):
            return .event(fill(predicate))
        case .sequence(var sequence):
            sequence.steps = sequence.steps.map { step in
                var step = step
                step.predicate = fill(step.predicate)
                return step
            }
            return .sequence(sequence)
        case .threshold(var threshold):
            threshold.predicate = fill(threshold.predicate)
            return .threshold(threshold)
        }
    }
}
