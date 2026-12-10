//
//  IndicatorCollectionsTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - A Mac's collections
/// Pins a Mac's set of collections: written as an array in name order, each name once, at most 256, and replaced or
/// taken out by name.
final class IndicatorCollectionsTests: XCTestCase {
    /// - Parameter name: A name.
    /// - Returns: A collection of that name with one literal.
    private func collection(_ name: String, _ value: String = "a") -> IndicatorCollection {
        IndicatorCollection(name: name, entries: [.init(.literal, value)])
    }

    /// The set writes an array in name order, whatever order it was made in, and reads back the same.
    func testEncodesAnArrayInNameOrder() throws {
        let collections = try IndicatorCollections([collection("zeta"), collection("alpha"), collection("mid_1")])
        XCTAssertEqual(collections.all.map(\.name), ["alpha", "mid_1", "zeta"])
        let data = try JSONEncoder().encode(collections)
        let array = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [[String: Any]])
        XCTAssertEqual(array.compactMap { $0["name"] as? String }, ["alpha", "mid_1", "zeta"])
        XCTAssertEqual(try JSONDecoder().decode(IndicatorCollections.self, from: data), collections)
        XCTAssertEqual(String(decoding: try JSONEncoder().encode(IndicatorCollections()), as: UTF8.self), "[]")
    }

    /// Two collections with one name don't make a set, from Swift or from JSON.
    func testRefusesARepeatedName() throws {
        XCTAssertEqual(thrown { try IndicatorCollections([self.collection("a"), self.collection("b"),
                                                          self.collection("a", "other")]) },
                       IndicatorCollections.Problem.sameName("a"))
        XCTAssertEqual(IndicatorCollections.Problem.sameName("a").description, "Two collections are named a.")
        let data = try JSONEncoder().encode([collection("a"), collection("a")])
        XCTAssertThrowsError(try JSONDecoder().decode(IndicatorCollections.self, from: data)) { error in
            guard case DecodingError.dataCorrupted(let context) = error else { return XCTFail("\(error)") }
            XCTAssertEqual(context.debugDescription, "Two collections are named a.")
        }
    }

    /// A set holds 256 collections, and refuses a 257th whether it's made with them or one is added.
    func testHoldsAtMost256() throws {
        let names = (0...256).map { "c\($0)" }
        var collections = try IndicatorCollections(names.prefix(256).map { collection($0) })
        XCTAssertEqual(collections.count, 256)
        XCTAssertEqual(thrown { try IndicatorCollections(names.map { self.collection($0) }) },
                       IndicatorCollections.Problem.tooMany(257))
        XCTAssertEqual(thrown { try collections.set(self.collection("c256")) },
                       IndicatorCollections.Problem.tooMany(257))
        XCTAssertEqual(IndicatorCollections.Problem.tooMany(257).description,
                       "A Mac has 256 collections at most, not 257.")
        try collections.set(collection("c0", "replaced"))
        XCTAssertEqual(collections.count, 256)
        XCTAssertEqual(collections["c0"]?.entries.first?.value, "replaced")
        let data = try JSONEncoder().encode(names.map { collection($0) })
        XCTAssertThrowsError(try JSONDecoder().decode(IndicatorCollections.self, from: data))
    }

    /// Setting adds or replaces by name, removing takes one out and gives it back, and a lookup finds one by name.
    func testSetRemoveAndLookUp() throws {
        var collections = IndicatorCollections()
        XCTAssertTrue(collections.isEmpty)
        try collections.set(collection("b"))
        try collections.set(collection("a"))
        try collections.set(collection("b", "new"))
        XCTAssertEqual(collections.all, [collection("a"), collection("b", "new")])
        XCTAssertEqual(collections["b"], collection("b", "new"))
        XCTAssertNil(collections["c"])
        XCTAssertEqual(collections.remove(named: "a"), collection("a"))
        XCTAssertNil(collections.remove(named: "a"))
        XCTAssertEqual(collections.all.map(\.name), ["b"])
    }

    /// The set's problem is its first collection's in name order, with that collection's name.
    func testProblemNamesTheCollection() throws {
        XCTAssertNil(try IndicatorCollections([collection("a")]).problem)
        let collections = try IndicatorCollections([IndicatorCollection(name: "z", entries: []),
                                                    IndicatorCollection(name: "b", entries: [.init(.subpath, "/a/")])])
        XCTAssertEqual(collections.problem,
                       #"The collection b: The subpath entry "/a/" must be a folder's whole path, without a slash at "#
                       + "its end.")
    }
}
