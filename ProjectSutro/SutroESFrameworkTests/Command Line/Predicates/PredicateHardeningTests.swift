//
//  PredicateHardeningTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 11/10/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Predicates someone typed
/// Pins what a predicate anyone can type can't do to the process that reads it, the Security Extension included.
/// `NSExpression` raises, and Swift can't catch it, when a property is read from an expression of another kind, and
/// a compile must take no longer for how a predicate nests.
final class PredicateHardeningTests: XCTestCase {
    /// A set that holds a key path among its constants names no event types, and is refused rather than read as
    /// constants: reading a key path's `constantValue` raises.
    func testASetWithAKeyPathIsRefused() {
        let source = #"es_event_type IN {"ES_EVENT_TYPE_NOTIFY_EXEC", target_path}"#
        XCTAssertEqual(PredicateEventTypes.namedEventTypes(in: NSPredicate(format: source)), [])
        guard case .failure = IndicatorCompiler.compile(source) else { return XCTFail("It compiled") }
    }

    /// `valueForKeyPath:` given a constant rather than a key path is refused for every audience: reading a
    /// constant's `keyPath` raises. A variable's key path still reads.
    func testValueForKeyPathOfAConstantIsRefused() {
        let inside = #"SUBQUERY(process_group, $e, FUNCTION($e, 'valueForKeyPath:', 'process.pid') == 1).@count > 0"#
        let outside = #"FUNCTION(SUBQUERY(process_group, $e, TRUEPREDICATE), 'valueForKeyPath:', 'x') == 1"#
        for audience in [PredicateAudience.search, .commandLine, .indicator] {
            XCTAssertThrowsError(try StreamFilter.Predicate(inside, for: audience), "\(audience.name)")
            XCTAssertThrowsError(try StreamFilter.Predicate(outside, for: audience), "\(audience.name)")
        }
        let variable = #"SUBQUERY(process_group, $e, $e.process.pid == 1).@count > 0"#
        XCTAssertNoThrow(try StreamFilter.Predicate(variable, for: .search))
        XCTAssertEqual(NSExpression(format: "$e.process.pid").keyPath(of: "e"), "process.pid")
        XCTAssertNil(NSExpression(format: "FUNCTION($e, 'valueForKeyPath:', 'process.pid')").keyPath(of: "e"))
    }

    /// `AND`s and `OR`s nested in turn, as deep as a rule may nest, compile at once: flattening each level twice
    /// took twice as long for every level, minutes for this one.
    func testAlternatingNestingCompilesAtOnce() {
        var source = #"context == "a""#
        for level in 0..<30 { source = "context == \"a\" \(level % 2 == 0 ? "OR" : "AND") (\(source))" }
        let start = Date()
        guard case .success = IndicatorCompiler.compile("event.exec != nil AND (\(source))") else {
            return XCTFail("It didn't compile")
        }
        XCTAssertLessThan(Date().timeIntervalSince(start), 1)
    }

    // MARK: Text the scanner or a walk can't survive
    /// A NUL ends `NSPredicate`'s scanner early: in `"x\<NUL>"` the backslash then escapes the end of the text, and
    /// the scanner ends the process, which no catch can stop. Text with a NUL is refused before anything parses it.
    func testANulIsRefusedBeforeParsing() {
        let text = "event.exec != nil AND process.executable.path == \"x\\\u{0}\""
        /// Checked first: on the old code, parsing it would end the test process.
        XCTAssertTrue(PredicateText.endsInsideQuote(text))
        for audience in [PredicateAudience.search, .commandLine, .indicator] {
            XCTAssertThrowsError(try StreamFilter.Predicate(text, for: audience), "\(audience.name)")
        }
        XCTAssertNotNil(IndicatorCompiler.problem(with: text))
        XCTAssertNotNil(IndicatorCompiler.problem(with: "event.exec != nil AND process.pid == 1\u{0} OR TRUEPREDICATE"))
    }

    /// `1 + 1 + ...` with no parentheses nests a function per `+`, deeper than the compiler's count of parentheses
    /// sees. It's refused before anything walks or prints it, on a queue's 512 KB stack as the Security Extension
    /// compiles, where printing it overflowed the stack. A long flat `OR` still reads.
    func testADeepChainIsRefusedWithoutWalkingIt() {
        let deep = "event.exec != nil AND process.pid == 1" + String(repeating: " + 1", count: 400)
        let compiled = expectation(description: "compiled on a queue")
        DispatchQueue(label: "compile").async {
            if case .success = IndicatorCompiler.compile(deep) { XCTFail("The chain compiled") }
            compiled.fulfill()
        }
        wait(for: [compiled], timeout: 10)
        XCTAssertThrowsError(try StreamFilter.Predicate(deep, for: .indicator))
        let wide = "event.exec != nil AND (" + (0..<150).map { "process.pid == \($0)" }.joined(separator: " OR ") + ")"
        XCTAssertNoThrow(try StreamFilter.Predicate(wide, for: .indicator))
        XCTAssertEqual(NSPredicate(format: "a == 1 + 2").nestingDepth(upTo: 48), 3)
    }

    /// Length is counted in UTF-16 units, at least one a character: combining marks made a predicate of a few
    /// characters many kilobytes long, which every pass over its text then read.
    func testLengthCountsUnitsNotCharacters() {
        let wide = "event.exec != nil AND process.executable.path == \"x" + String(repeating: "\u{0301}", count: 20_000)
            + "\""
        XCTAssertLessThan(wide.count, StreamFilter.Predicate.maxLength)
        XCTAssertThrowsError(try StreamFilter.Predicate(wide, for: .indicator))
        XCTAssertThrowsError(try IndicatorFile.validateIncoming([ownIndicator("Wide", wide)])) { error in
            XCTAssertEqual(error as? IndicatorFileError, .predicateTooLong("Wide"))
        }
    }
}
