//
//  IndicatorCollectionVectorTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Vectors shared with the indicators repository
/// Checks Mac Monitor's expansion against the indicators repository's: each vector in `collection-vectors.json`, which
/// `Scripts/Generate/generate-collection-vectors.py` writes from mmilib, is either a predicate and the text mmilib
/// expands it to, or one mmilib refuses. Swift's text must parse to an equal predicate, and the same text where mmilib
/// left the predicate's spacing as it was, byte for byte. A refusal must be refused.
final class IndicatorCollectionVectorTests: XCTestCase {
    /// One vector.
    private struct Vector: Decodable {
        let name: String
        let collections: [IndicatorCollection]
        let predicate: String
        let expanded: String?
        let refused: Bool?
    }

    /// The fixture's vectors.
    private struct Fixture: Decodable {
        let cases: [Vector]
    }

    /// - Returns: Every vector in the fixture.
    private func vectors() throws -> [Vector] {
        let url = try XCTUnwrap(Bundle(for: Self.self).url(forResource: "collection-vectors.json", withExtension: nil,
                                                           subdirectory: "Fixtures/Collections"))
        return try JSONDecoder().decode(Fixture.self, from: Data(contentsOf: url)).cases
    }

    /// Swift expands each predicate to one that parses equal to mmilib's, byte for byte where mmilib kept the
    /// spacing, canonically equal spellings kept apart, and refuses each one mmilib refuses.
    func testExpansionMatchesTheIndicatorsRepository() throws {
        let vectors = try vectors()
        XCTAssertGreaterThanOrEqual(vectors.count, 85)
        for vector in vectors {
            let collections = try IndicatorCollections(vector.collections)
            let result = Result { try collections.expanded(vector.predicate) }
            if vector.refused == true {
                XCTAssertNotNil(result.failure, "\(vector.name) expanded, but mmilib refuses it.")
                continue
            }
            let expected = try XCTUnwrap(vector.expanded, vector.name)
            guard case .success(let text) = result else {
                XCTFail("\(vector.name) was refused: \(result.failure!)")
                continue
            }
            let swift = try PredicateBridge.predicate(withFormat: text)
            let mmilib = try PredicateBridge.predicate(withFormat: expected)
            XCTAssertEqual(swift, mmilib, "\(vector.name): \(swift.predicateFormat) isn't \(mmilib.predicateFormat)")
            if !vector.predicate.contains(where: \.isNewline), !vector.predicate.contains("  ") {
                XCTAssertEqual(Array(text.utf8), Array(expected.utf8), vector.name)
            }
        }
    }

    /// The vectors cover each kind, `ANY`, `NOT`, lists, `.@count`, a `SUBQUERY` and each refusal mmilib shares,
    /// and every collection but the empty one and the one that lists entries again, which only expansion's own
    /// check of repeats reads, is one Mac Monitor can save.
    func testVectorsCoverTheDecidedCases() throws {
        let vectors = try vectors()
        let kinds = Set(vectors.flatMap(\.collections).flatMap(\.entries).map(\.kind))
        XCTAssertEqual(kinds, Set(IndicatorCollection.Entry.Kind.allCases))
        XCTAssertTrue(vectors.flatMap(\.collections).contains(where: \.caseInsensitive))
        for word in ["ANY ", "NOT ", "@count", "SUBQUERY", "lineage.", " AND ", " OR ", "("] {
            XCTAssertTrue(vectors.contains { $0.refused == nil && $0.predicate.contains(word) }, word)
        }
        XCTAssertGreaterThanOrEqual(vectors.filter { $0.refused == true }.count, 8)
        for collection in vectors.flatMap(\.collections) where !collection.entries.isEmpty {
            let repeats = Set(collection.entries.map(\.identity)).count < collection.entries.count
            XCTAssertEqual(collection.problem != nil, repeats, collection.name)
        }
        XCTAssertTrue(vectors.contains { $0.collections.contains { $0.name == "repeated_entries" } })
    }
}
