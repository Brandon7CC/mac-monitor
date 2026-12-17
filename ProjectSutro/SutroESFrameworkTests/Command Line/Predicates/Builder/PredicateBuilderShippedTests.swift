//
//  PredicateBuilderShippedTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Shipped predicates in the builder
/// Runs every predicate Mac Monitor ships through the builder's check, and each it accepts through a real
/// `NSPredicateEditor` with the real templates: the editor shows it, reads it back as the same predicate, and the text
/// written from what it reads back parses to the same predicate again. The editor can't show one the check refuses.
@MainActor
final class PredicateBuilderShippedTests: XCTestCase {
    /// The share of shipped predicates that open in the builder, at least.
    private static let builderShare = 0.9
    /// The width of the indicator editor's predicate field with overlay scrollers, as measured on macOS 27.
    private static let fieldWidth: CGFloat = 505

    /// Every accepted predicate is shown exactly, and most open in the builder. What stays in the text is listed by
    /// reason.
    func testShippedPredicatesInTheBuilder() throws {
        let shipped = try shippedPredicates()
        var refusals: [String: [String]] = [:]
        var accepted = 0
        for predicate in shipped {
            switch PredicateBuilder.read(predicate.text) {
            case .failure(let refusal):
                refusals[refusal.description, default: []].append(predicate.name)
                let parsed = try indicatorPredicate(predicate.text)
                XCTAssertFalse(PredicateBuilder.show(parsed, in: builderEditor()), predicate.name)
            case .success(let parsed):
                accepted += 1
                let shown = try builderRoundTrip(predicate.text).shown
                XCTAssertEqual(shown, parsed, predicate.name)
                let written = PredicateBuilder.text(of: shown)
                XCTAssertEqual(try indicatorPredicate(written), parsed, "\(predicate.name): \(written)")
                XCTAssertEqual(PredicateEditorMode(text: predicate.text).mode, .builder, predicate.name)
            }
        }
        let lines = refusals.sorted { $0.value.count > $1.value.count }.map {
            "\($0.value.count) \($0.key) \($0.value.joined(separator: ", "))"
        }
        print("Builder opens \(accepted) of \(shipped.count) shipped predicates. Text keeps:\n"
              + lines.joined(separator: "\n"))
        XCTAssertGreaterThan(shipped.count, 20)
        XCTAssertGreaterThanOrEqual(Double(accepted) / Double(shipped.count), Self.builderShare)
    }

    /// Every shipped predicate the builder opens fits the indicator editor's field, so no row's buttons are cut off.
    func testShippedPredicatesFitTheField() throws {
        for predicate in try shippedPredicates() {
            guard case .success = PredicateBuilder.read(predicate.text) else { continue }
            let editor = try builderRoundTrip(predicate.text).editor
            editor.setFrameSize(NSSize(width: Self.fieldWidth, height: editor.frame.height))
            XCTAssertLessThanOrEqual(PredicateBuilder.width(of: editor), Self.fieldWidth, predicate.name)
        }
    }

    /// A refused shipped predicate opens in the text, with its reason, and Builder stays off.
    func testRefusedShippedPredicatesOpenInText() throws {
        for predicate in try shippedPredicates() {
            guard case .failure(let refusal) = PredicateBuilder.read(predicate.text) else { continue }
            var mode = PredicateEditorMode(text: predicate.text)
            XCTAssertEqual(mode.mode, .text, predicate.name)
            XCTAssertEqual(mode.refusal, refusal, predicate.name)
            mode.select(.builder, text: predicate.text)
            XCTAssertEqual(mode.mode, .text, predicate.name)
        }
    }
}
