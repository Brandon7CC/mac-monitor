//
//  PredicateBuilderMoveTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/11/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Moving a row
/// Pins how a dragged row or group moves in the builder's predicate (``PredicateBuilder/move(from:to:in:)``): within
/// its group, into and out of groups at any depth, across All, Any and None, and the moves it refuses. Then the places
/// a row can land in a gap between two rows.
final class PredicateBuilderMoveTests: XCTestCase {
    /// - Parameters:
    ///   - shape: Rows written short.
    ///   - source: The moved row's index path.
    ///   - destination: Where it goes.
    /// - Returns: The moved rows written short, or "nil" when the move is refused.
    private func move(_ shape: String, from source: IndexPath, to destination: IndexPath) throws -> String {
        self.shape(of: PredicateBuilder.move(from: source, to: destination, in: try rows(shape)))
    }

    /// Rows move up and down among the root's rows. The destination counts the rows before the move.
    func testWithinTheRoot() throws {
        let rows = "All(a, b, c)"
        XCTAssertEqual(try move(rows, from: [0], to: [2]), "All(b, a, c)")
        XCTAssertEqual(try move(rows, from: [0], to: [3]), "All(b, c, a)")
        XCTAssertEqual(try move(rows, from: [2], to: [0]), "All(c, a, b)")
        XCTAssertEqual(try move(rows, from: [1], to: [0]), "All(b, a, c)")
        XCTAssertEqual(try move("Any(a, !b)", from: [1], to: [0]), "Any(!b, a)")
    }

    /// A row goes into a group of another type as its first or last row.
    func testIntoAGroup() throws {
        let rows = "All(a, Any(b, c), d)"
        XCTAssertEqual(try move(rows, from: [0], to: [1, 0]), "All(Any(a, b, c), d)")
        XCTAssertEqual(try move(rows, from: [2], to: [1, 2]), "All(a, Any(b, c, d))")
        XCTAssertEqual(try move(rows, from: [2], to: [1, 1]), "All(a, Any(b, d, c))")
    }

    /// A row leaves its group for the group's parent, before or after the group. A group left with one row stays.
    func testOutOfAGroup() throws {
        let rows = "All(a, Any(b, c), d)"
        XCTAssertEqual(try move(rows, from: [1, 0], to: [1]), "All(a, b, Any(c), d)")
        XCTAssertEqual(try move(rows, from: [1, 1], to: [2]), "All(a, Any(b), c, d)")
        XCTAssertEqual(try move(rows, from: [1, 0], to: [3]), "All(a, Any(c), d, b)")
    }

    /// A group can't go into itself or a group inside it.
    func testAGroupIntoItselfIsRefused() throws {
        let rows = "All(a, Any(b, None(c, d)))"
        XCTAssertEqual(try move(rows, from: [1], to: [1, 0]), "nil")
        XCTAssertEqual(try move(rows, from: [1], to: [1, 2]), "nil")
        XCTAssertEqual(try move(rows, from: [1], to: [1, 1, 0]), "nil")
        XCTAssertEqual(try move(rows, from: [1], to: [0]), "All(Any(b, None(c, d)), a)")
    }

    /// A group the move leaves empty is gone, and so is a group left empty by its removal. The destination still
    /// counts the rows before the move.
    func testEmptiedGroupsAreRemoved() throws {
        XCTAssertEqual(try move("All(a, Any(b), c)", from: [1, 0], to: [3]), "All(a, c, b)")
        XCTAssertEqual(try move("All(a, Any(None(b)), c)", from: [1, 0, 0], to: [0]), "All(b, a, c)")
        XCTAssertEqual(try move("All(Any(b), a)", from: [0, 0], to: [2]), "All(a, b)")
        XCTAssertEqual(try move("All(a, Any(None(b)), c)", from: [1, 0, 0], to: [3]), "All(a, c, b)")
    }

    /// A row dropped in a group the move itself empties lands where it was dropped, not in the next group.
    func testADropWhereTheMoveEmptiesAGroup() throws {
        XCTAssertEqual(try move("All(a, Any(None(b)), Any(x))", from: [1, 0, 0], to: [1, 1]), "All(a, Any(b), Any(x))")
        XCTAssertEqual(try move("All(Any(None(b)), Any(x))", from: [0, 0, 0], to: [0, 1]), "All(Any(b), Any(x))")
        XCTAssertEqual(try move("All(Any(None(b), c), d)", from: [0, 0, 0], to: [0, 1]), "All(Any(b, c), d)")
    }

    /// Moves of predicates read from text, checked by their text. The rows written short are read with the same
    /// tree the move uses, so these check the move against the parser instead.
    func testMovesOfPredicatesReadFromText() throws {
        let ids = ["a", "b", "c", "d"].map { #"process.signing_id == "\#($0)""# }
        let (a, b, c, d) = (ids[0], ids[1], ids[2], ids[3])
        let cases: [(text: String, source: IndexPath, destination: IndexPath, moved: String)] = [
            ("\(a) AND (\(b) OR \(c)) AND \(d)", [2], [1, 0], "\(a) AND (\(d) OR \(b) OR \(c))"),
            ("\(a) AND (\(b) OR NOT (\(c) OR \(d)))", [1, 1, 0], [0], "\(c) AND \(a) AND (\(b) OR NOT \(d))"),
            ("NOT (\(a) OR \(b)) AND \(c)", [1], [0, 1], "NOT (\(a) OR \(c) OR \(b))"),
            ("\(a) AND NOT (\(b) OR \(c))", [1, 0], [0], "\(b) AND \(a) AND NOT \(c)"),
        ]
        for (text, source, destination, expected) in cases {
            let moved = PredicateBuilder.move(from: source, to: destination, in: try indicatorPredicate(text))
            XCTAssertEqual(moved?.predicateFormat, try indicatorPredicate(expected).predicateFormat, text)
        }
    }

    /// A None group keeps its type: `NOT` of its one row, or of its rows' `OR`.
    func testNoneGroupsKeepTheirType() throws {
        let rows = "All(None(a, b), c)"
        XCTAssertEqual(try move(rows, from: [1], to: [0, 1]), "All(None(a, c, b))")
        let one = try XCTUnwrap(PredicateBuilder.move(from: [0, 0], to: [2], in: try self.rows(rows)))
        XCTAssertEqual(shape(of: one), "All(None(b), c, a)")
        let none = try XCTUnwrap((one as? NSCompoundPredicate)?.subpredicates.first as? NSCompoundPredicate)
        XCTAssertEqual(none.compoundPredicateType, .not)
        XCTAssertTrue(none.subpredicates.first is NSComparisonPredicate)
        let many = try XCTUnwrap(PredicateBuilder.move(from: [1], to: [0, 0], in: try self.rows(rows)))
        XCTAssertEqual(many.predicateFormat, try self.rows("All(None(c, a, b))").predicateFormat)
        XCTAssertTrue(many.predicateFormat.contains(" OR "), many.predicateFormat)
    }

    /// A move onto the row's own place, of the root, or to a place that isn't there changes nothing.
    func testMovesThatChangeNothing() throws {
        let rows = "All(a, Any(b, c))"
        XCTAssertEqual(try move(rows, from: [0], to: [0]), "nil")
        XCTAssertEqual(try move(rows, from: [0], to: [1]), "nil")
        XCTAssertEqual(try move(rows, from: [1, 1], to: [1, 2]), "nil")
        XCTAssertEqual(try move(rows, from: [], to: [0]), "nil")
        XCTAssertEqual(try move(rows, from: [3], to: [0]), "nil")
        XCTAssertEqual(try move(rows, from: [0], to: [5]), "nil")
        XCTAssertEqual(try move(rows, from: [1], to: [0, 0]), "nil")
        XCTAssertEqual(try move(rows, from: [0], to: []), "nil")
    }

    /// Rows move between groups three deep, and every other row keeps its place.
    func testThreeLevels() throws {
        let rows = "All(a, Any(b, None(c, d), e), f)"
        XCTAssertEqual(try move(rows, from: [1, 1, 1], to: [0]), "All(d, a, Any(b, None(c), e), f)")
        XCTAssertEqual(try move(rows, from: [1, 1], to: [3]), "All(a, Any(b, e), f, None(c, d))")
        XCTAssertEqual(try move(rows, from: [2], to: [1, 1, 1]), "All(a, Any(b, None(c, f, d), e))")
        XCTAssertEqual(try move(rows, from: [0], to: [1, 1, 2]), "All(Any(b, None(c, d, a), e), f)")
    }

    /// A None group can't be left holding one Any group of one row: that's `NOT` of an `OR` of one, which the
    /// builder can't show.
    func testAMoveTheBuilderCantShowIsRefused() throws {
        XCTAssertEqual(try move("All(None(Any(a), b), c)", from: [0, 1], to: [2]), "nil")
        XCTAssertEqual(try move("All(None(Any(a, d), b), c)", from: [0, 1], to: [2]), "All(None(a, d), c, b)")
    }

    /// The moved predicate reads back through the builder's check and text unchanged.
    func testMovedPredicatesReadBack() throws {
        let moved = try XCTUnwrap(PredicateBuilder.move(from: [2], to: [1, 1, 0],
                                                        in: try rows("All(a, Any(b, None(c, !d)), e)")))
        let text = PredicateBuilder.text(of: moved)
        XCTAssertEqual(text, #"process.signing_id == "a" AND (process.signing_id == "b" OR NOT "#
                       + #"(process.signing_id == "e" OR process.signing_id == "c" OR NOT process.signing_id "#
                       + #"CONTAINS "d"))"#)
        XCTAssertEqual(try PredicateBuilder.read(text).get(), moved)
    }

    /// The places in each gap of `All(a, Any(b, c), d)`: none above the root, first in a group below its row, and
    /// after a group's last row both in the group and after it.
    func testDestinationsInAGap() throws {
        let rows: [(path: IndexPath, isGroup: Bool)] = [
            ([], true), ([0], false), ([1], true), ([1, 0], false), ([1, 1], false), ([2], false),
        ]
        let places = (0...rows.count + 1).map { PredicateBuilder.destinations(atGap: $0, rows: rows) }
        XCTAssertEqual(places, [[], [[0]], [[1]], [[1, 0]], [[1, 1]], [[1, 2], [2]], [[3]], []])
        let empty: [(path: IndexPath, isGroup: Bool)] = [([], true), ([0], true), ([1], false)]
        XCTAssertEqual(PredicateBuilder.destinations(atGap: 2, rows: empty), [[0, 0], [1]])
        XCTAssertEqual(PredicateBuilder.destinations(atGap: 1, rows: [([], false)]), [])
    }
}
