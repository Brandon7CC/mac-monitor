//
//  PredicateTextCollectionTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Collections in a predicate's text
/// Pins how the predicate editor reads collections: a known `$name` is colored as one, outside strings and apart from
/// a `SUBQUERY`'s variables, and a name typed after an uppercase `IN` completes to the Mac's collections.
final class PredicateTextCollectionTests: XCTestCase {
    /// The Mac's collections in these tests.
    private var collections: IndicatorCollections {
        get throws { try IndicatorCollections([launchFolders(), launchFolders("agent_folders"), programNames()]) }
    }

    /// - Parameters:
    ///   - text: A predicate.
    ///   - ranges: Ranges in it.
    /// - Returns: The text of each range.
    private func texts(_ text: String, _ ranges: [NSRange]) -> [String] {
        ranges.map { (text as NSString).substring(with: $0) }
    }

    /// Only a `$name` a collection has is colored: not one in a string, a variable with keys, a `SUBQUERY`'s
    /// variable or a name no collection has. With no collections, nothing is.
    func testAKnownNameIsColoredAsACollection() throws {
        let text = #"target_path IN $launch_folders AND process.executable.path IN $missing AND "#
            + #"target.executable.name IN $programs AND context == "$programs" AND "#
            + "SUBQUERY(event.exec.fds, $programs, $programs.fd == 1).@count > 0"
        XCTAssertEqual(texts(text, PredicateText.collectionRanges(in: text, of: try collections)),
                       ["$launch_folders"], "A SUBQUERY's variable hides the collection of its name")
        let plain = "target_path IN $launch_folders OR target.executable.name IN $programs"
        XCTAssertEqual(texts(plain, PredicateText.collectionRanges(in: plain, of: try collections)),
                       ["$launch_folders", "$programs"])
        XCTAssertEqual(PredicateText.collectionRanges(in: plain, of: IndicatorCollections()), [])
        XCTAssertEqual(PredicateText.collectionRanges(in: "process.pid == 1", of: try collections), [])
    }

    /// A name typed right after an uppercase `IN` completes to the collections it starts, in name order, and `$`
    /// alone to every one. Elsewhere, in a string, after a lowercase `in`, or once it's whole, it doesn't, and a
    /// search, which has no collections, completes as before.
    func testANameAfterInCompletesToTheMacsCollections() throws {
        /// - Parameter text: A predicate typed up to its end.
        /// - Returns: The words its end completes to, and the text they replace.
        func completed(_ text: String) throws -> (typed: String, words: [String])? {
            let at = (text as NSString).length
            return try PredicateText.completions(in: text, at: at, for: .indicator, collections: collections).map {
                ((text as NSString).substring(with: $0.range), $0.items.map(\.word))
            }
        }
        let everyOne = try XCTUnwrap(completed("target_path IN $"))
        XCTAssertEqual(everyOne.typed, "$")
        XCTAssertEqual(everyOne.words, ["$agent_folders", "$launch_folders", "$programs"])
        XCTAssertEqual(try completed("target_path IN  $la")?.words, ["$launch_folders"])
        XCTAssertEqual(try completed("target_path IN $LA")?.words, ["$launch_folders"])
        XCTAssertNil(try completed("target_path IN $launch_folders"))
        XCTAssertNil(try completed("target_path in $la"))
        XCTAssertNil(try completed("target_path == $la"))
        XCTAssertNil(try completed(#"context == "IN $la"#))
        XCTAssertNil(try completed("SUBQUERY(event.exec.fds, $programs, $programs.fd IN $pro"))

        let item = try XCTUnwrap(PredicateText.completions(in: "x IN $pro", at: 9, for: .indicator,
                                                           collections: collections)?.items.first)
        XCTAssertEqual(item.kind, .collection)
        XCTAssertEqual(item.summary, "2 entries.")
        let described = try XCTUnwrap(PredicateText.completions(in: "x IN $la", at: 8, for: .indicator,
                                                                collections: collections)?.items.first)
        XCTAssertEqual(described.summary, "Where launchd reads property lists. 2 entries.")
        XCTAssertNil(PredicateText.completions(in: "x IN $pro", at: 9, for: .search))
    }
}
