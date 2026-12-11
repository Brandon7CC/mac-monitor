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


// MARK: - Rows in short
/// A builder's rows written short, for the tests that move them: `All(a, Any(b, !c), None(d))`. A letter is a row
/// comparing `process.signing_id` with it, and `!` before one is a `does not contain` row of it. All, Any and None
/// are groups.
extension XCTestCase {
    private static let groupNames: [(name: String, type: NSCompoundPredicate.LogicalType)] = [
        ("All", .and), ("Any", .or), ("None", .not),
    ]

    /// - Parameter shape: Rows written short.
    /// - Returns: The predicate the editor reads back from those rows.
    /// - Throws: An `XCTest` failure if the shape doesn't read.
    func rows(_ shape: String) throws -> NSPredicate {
        var text = Substring(shape.filter { !$0.isWhitespace })
        let tree = try readRows(&text)
        XCTAssertTrue(text.isEmpty, shape)
        return tree.predicate
    }

    /// - Parameter predicate: A predicate the builder shows, or `nil`.
    /// - Returns: Its rows written short, or `nil`.
    func shape(of predicate: NSPredicate?) -> String {
        predicate.map { shape(of: PredicateBuilder.RowTree($0)) } ?? "nil"
    }

    /// - Parameter text: Rows written short, which it reads past one row or group.
    /// - Returns: The row or group.
    /// - Throws: An `XCTest` failure at the end of the text.
    private func readRows(_ text: inout Substring) throws -> PredicateBuilder.RowTree {
        for (name, type) in Self.groupNames where text.hasPrefix(name + "(") {
            text = text.dropFirst(name.count + 1)
            var rows: [PredicateBuilder.RowTree] = []
            while !text.hasPrefix(")") {
                rows.append(try readRows(&text))
                if text.hasPrefix(",") { text = text.dropFirst() }
            }
            text = text.dropFirst()
            return .group(type, rows)
        }
        let negated = text.hasPrefix("!")
        text = text.dropFirst(negated ? 1 : 0)
        let letter = try XCTUnwrap(text.first, "A row is missing.")
        text = text.dropFirst()
        let comparison = #"process.signing_id \#(negated ? "CONTAINS" : "==") "\#(letter)""#
        return .row(try indicatorPredicate(negated ? "NOT " + comparison : comparison))
    }

    /// - Parameter tree: A row or group.
    /// - Returns: It written short.
    func shape(of tree: PredicateBuilder.RowTree) -> String {
        switch tree {
        case .row(let row):
            let compound = row as? NSCompoundPredicate
            let comparison = row as? NSComparisonPredicate ?? compound?.subpredicates.first as? NSComparisonPredicate
            guard let right = comparison?.rightExpression, right.expressionType == .constantValue,
                  let letter = right.constantValue as? String else { return row.predicateFormat }
            return (compound == nil ? "" : "!") + letter
        case .group(let type, let rows):
            let name = Self.groupNames.first { $0.type == type }?.name ?? "?"
            return name + "(" + rows.map { shape(of: $0) }.joined(separator: ", ") + ")"
        }
    }
}
