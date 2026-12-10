//
//  XCTestCase+PredicateBuilder.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
import AppKit
@testable import SutroESFramework


// MARK: - Predicate builder
/// The indicator editor's builder for the tests: a real `NSPredicateEditor` with the builder's templates, the
/// predicates Mac Monitor ships, and a predicate as the builder reads it back.
extension XCTestCase {
    /// One predicate Mac Monitor ships: an indicator's, or a sequence step's.
    struct ShippedPredicate {
        /// The indicator's name, and the step's after a colon.
        let name: String
        let text: String
    }

    /// Every predicate the shipped indicators and the signed fixture packs hold: each rule on one event's, each
    /// threshold's, and each sequence step's.
    ///
    /// - Returns: The predicates, with their indicators' names.
    /// - Throws: An `XCTest` failure if a fixture pack is missing.
    func shippedPredicates() throws -> [ShippedPredicate] {
        let packs = try [2, 3].flatMap { try releaseFixture($0).pack.indicators }
        return (Indicator.defaults + packs).flatMap { indicator in
            indicator.rule.predicates.map { step, text in
                ShippedPredicate(name: indicator.name + (step.map { ": " + $0 } ?? ""), text: text)
            }
        }
    }

    /// A predicate shown in a builder: what its text parses to, what the editor reads back, and the editor.
    struct BuilderRoundTrip {
        let parsed: NSPredicate
        let shown: NSPredicate?
        let editor: NSPredicateEditor
    }

    /// An editor as a predicate field's builder makes it, in an application, as its controls need.
    ///
    /// - Parameter collections: The Mac's collections' names.
    /// - Returns: The editor.
    @MainActor
    func builderEditor(collections: [String] = []) -> NSPredicateEditor {
        _ = NSApplication.shared
        let editor = PredicateBuilder.editor(collections: collections)
        editor.frame = NSRect(x: 0, y: 0, width: 520, height: 400)
        return editor
    }

    /// Show a predicate's text in a builder, and read the predicate back from its rows.
    ///
    /// - Parameters:
    ///   - text: A predicate the builder accepts.
    ///   - collections: The Mac's collections' names.
    ///   - file: The test's file, for a failure.
    ///   - line: The test's line, for a failure.
    /// - Returns: The predicate the text parses to, the editor's, and the editor.
    /// - Throws: An `XCTest` failure if the builder refuses it.
    @MainActor
    func builderRoundTrip(_ text: String, collections: [String] = [], file: StaticString = #filePath,
                          line: UInt = #line) throws -> BuilderRoundTrip {
        let parsed = try accepted(text, file: file, line: line)
        let editor = builderEditor(collections: collections)
        XCTAssertTrue(PredicateBuilder.show(parsed, in: editor), text, file: file, line: line)
        editor.reloadPredicate()
        return BuilderRoundTrip(parsed: parsed, shown: editor.objectValue as? NSPredicate, editor: editor)
    }

    /// - Parameters:
    ///   - text: A predicate the builder should accept.
    ///   - file: The test's file, for a failure.
    ///   - line: The test's line, for a failure.
    /// - Returns: It parsed.
    /// - Throws: An `XCTest` failure with the builder's reason if it refuses it.
    func accepted(_ text: String, file: StaticString = #filePath, line: UInt = #line) throws -> NSPredicate {
        let read = PredicateBuilder.read(text)
        if case .failure(let refusal) = read { XCTFail("\(text): \(refusal)", file: file, line: line) }
        return try XCTUnwrap(try? read.get(), file: file, line: line)
    }

    /// - Parameter text: A predicate's text.
    /// - Returns: It parsed as an indicator reads it.
    /// - Throws: An `XCTest` failure if it doesn't parse.
    func indicatorPredicate(_ text: String) throws -> NSPredicate {
        try XCTUnwrap(try? PredicateBridge.predicate(withFormat: PredicateText.comparingBooleans(text)), text)
    }
}
