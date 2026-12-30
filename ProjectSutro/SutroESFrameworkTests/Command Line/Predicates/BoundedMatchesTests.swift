//
//  BoundedMatchesTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/29/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Nested MATCHES
/// Pins that ``BoundedMatches`` reaches a `MATCHES` wherever a predicate can nest one: in a `SUBQUERY` that is a side
/// of another `MATCHES`, or an operand of a set operation.
final class BoundedMatchesTests: XCTestCase {
    /// An exec whose one certificate's summary makes `(a+)+b` backtrack without end.
    private let record: NSDictionary = [
        "process": ["signing_id": "com.apple.ls"],
        "event": ["exec": ["certificate_chain": [["summary": String(repeating: "a", count: 64)]]]]
    ]

    /// Predicates that hold a `SUBQUERY` whose `MATCHES` has the pattern.
    ///
    /// - Parameter pattern: The inner `MATCHES` pattern.
    /// - Returns: The predicates.
    private func nesting(_ pattern: String) -> [String] {
        let subquery = "SUBQUERY(event.exec.certificate_chain, $c, $c.summary MATCHES '\(pattern)')"
        let sets = ["UNION", "INTERSECT", "MINUS"].flatMap {
            ["\(subquery) \($0) {'x'} != nil", "{'x'} \($0) \(subquery) != nil"]
        }
        return sets + ["\(subquery).@count MATCHES '.*'",
                       "process.signing_id MATCHES \(subquery).@count",
                       "count({1} UNION \(subquery)) > 0"]
    }

    /// An inner `MATCHES` gives up on a value as any other does, and its failure is the one reported.
    ///
    /// - Throws: ``CommandLineUsageError`` if a predicate can't be used.
    func testNestedMatchesHasATimeLimit() throws {
        for source in nesting("(a+)+b") {
            let predicate = try StreamFilter.Predicate(source)
            let done = expectation(description: source)
            var reason: String?
            /// On another queue, so a `MATCHES` without a limit fails the test instead of hanging it.
            DispatchQueue.global().async { [record] in
                do {
                    _ = try predicate.evaluate(on: record)
                } catch {
                    reason = (error as? StreamFilterError)?.reason
                }
                done.fulfill()
            }
            guard XCTWaiter().wait(for: [done], timeout: 2) == .completed else {
                return XCTFail("No time limit: \(source)")
            }
            XCTAssertTrue(reason?.hasPrefix("MATCHES gave up on a value") == true, "\(source): \(reason ?? "matched")")
        }
    }

    /// An inner constant pattern that isn't a regular expression is refused before any event is read.
    func testNestedPatternsAreChecked() {
        for source in nesting("a)(") {
            XCTAssertThrowsError(try StreamFilter.Predicate(source), source) { error in
                XCTAssertTrue("\(error)".contains("its pattern isn't a regular expression"), "\(source): \(error)")
            }
        }
    }

    /// `TERNARY` could hold a `MATCHES` without a `SUBQUERY`, and is refused.
    func testTernaryIsRefused() {
        let source = "TERNARY(process.signing_id MATCHES '(a+)+b', 1, 2) == 1"
        XCTAssertThrowsError(try StreamFilter.Predicate(source)) { error in
            XCTAssertTrue("\(error)".hasPrefix("--predicate can't use TERNARY"), "\(error)")
        }
    }
}
