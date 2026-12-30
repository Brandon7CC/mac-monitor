//
//  IndicatorCollectionKindExpansionTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/16/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - What each kind of entry expands to
/// Pins the text each kind of entry expands to, for one entry and for `target_path`, as the indicators repository's
/// `docs/collections-and-definitions.md` promises it. A pack carries an entry's predicate expanded by that
/// repository, and Mac Monitor uses the form that names the collections only when its own expansion is the same text,
/// byte for byte. So a kind whose text differs here quietly runs expanded. The text is for a predicate that is only
/// the use of the collection, which has no parentheses around its alternatives.
final class IndicatorCollectionKindExpansionTests: XCTestCase {
    /// Each kind with a value, and the text the repository's documentation gives for it.
    private static let promised: [(entry: IndicatorCollection.Entry, text: String)] = [
        (.init(.literal, "MH_EXECUTE"), #"target_path == "MH_EXECUTE""#),
        (.init(.subpath, "/Library/Keychains"),
         #"target_path == "/Library/Keychains" OR target_path BEGINSWITH "/Library/Keychains/""#),
        (.init(.prefix, "/private/tmp/."), #"target_path BEGINSWITH "/private/tmp/.""#),
        (.init(.suffix, ".keychain-db"), #"target_path ENDSWITH ".keychain-db""#),
        (.init(.contains, "defaults import"), #"target_path CONTAINS "defaults import""#),
        (.init(.like, "*.sparsebundle/bands/*"), #"target_path LIKE "*.sparsebundle/bands/*""#),
        (.init(.home, ".ssh/id_ed25519"), #"""
            (target_path LIKE "/Users/*/.ssh/id_ed25519" AND NOT target_path LIKE "/Users/*/*/.ssh/id_ed25519") \#
            OR target_path == "/private/var/root/.ssh/id_ed25519"
            """#),
        (.init(.homeSubpath, ".ssh"), #"""
            (target_path LIKE "/Users/*/.ssh" AND NOT target_path LIKE "/Users/*/*/.ssh") \#
            OR (target_path LIKE "/Users/*/.ssh/*" AND NOT target_path LIKE "/Users/*/*/.ssh/*") \#
            OR target_path == "/private/var/root/.ssh" OR target_path BEGINSWITH "/private/var/root/.ssh/"
            """#),
        (.init(.homePrefix, "Library/Caches/"), #"""
            (target_path LIKE "/Users/*/Library/Caches/*" AND NOT target_path LIKE "/Users/*/*/Library/Caches/*") \#
            OR target_path BEGINSWITH "/private/var/root/Library/Caches/"
            """#),
    ]

    /// Every kind is covered, so a new kind can't go unpinned.
    func testEveryKindIsPinned() {
        XCTAssertEqual(Set(Self.promised.map(\.entry.kind)), Set(IndicatorCollection.Entry.Kind.allCases))
    }

    /// Each entry, alone in a collection, expands to the documented text.
    func testEachKindExpandsAsTheDocumentationSays() throws {
        for (entry, text) in Self.promised {
            let collection = IndicatorCollection(name: "one", holds: .paths, entries: [entry])
            XCTAssertEqual(try IndicatorCollections([collection]).expanded("target_path IN $one"), text,
                           entry.kind.rawValue)
        }
    }

    /// A collection's literals join into one `IN` set, in the order the entries have them, among the other entries.
    func testLiteralsJoinIntoOneSet() throws {
        let collection = IndicatorCollection(name: "mixed", holds: .paths, entries: [
            .init(.literal, "/a"), .init(.suffix, ".x"), .init(.literal, "/b")])
        XCTAssertEqual(try IndicatorCollections([collection]).expanded("target_path IN $mixed"),
                       #"target_path IN {"/a", "/b"} OR target_path ENDSWITH ".x""#)
    }
}
