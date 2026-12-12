//
//  IndicatorCollectionTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - A collection
/// Pins how a collection reads and writes, with exactly the decided keys, and each of its checks at its edges: the
/// name, the description, how many entries, each kind's value rules ported from the indicators repository's linter,
/// control characters, each kind's byte limit and an entry listed twice.
final class IndicatorCollectionTests: XCTestCase {
    /// A collection with every kind of entry.
    private static let everyKind = IndicatorCollection(
        name: "every_kind", description: "One of each.", holds: .paths, caseInsensitive: true, entries: [
            .init(.literal, "/bin/sh"), .init(.subpath, "/Library/LaunchAgents"), .init(.prefix, "/private/tmp/"),
            .init(.suffix, ".plist"), .init(.contains, "Application Support"), .init(.like, "/Library/*/com.*.plist"),
            .init(.home, ".ssh/id_rsa"), .init(.homeSubpath, "Library/LaunchAgents"), .init(.homePrefix, "Library/"),
        ])

    /// - Parameters:
    ///   - kind: An entry's kind.
    ///   - value: Its value.
    /// - Returns: Why a collection holding only that entry can't be used, or `nil`.
    private func problem(_ kind: IndicatorCollection.Entry.Kind, _ value: String) -> String? {
        IndicatorCollection(name: "one", entries: [.init(kind, value)]).problem
    }

    // MARK: Reading and writing

    /// A collection writes exactly its name, description, holds, caseInsensitive and entries, each entry exactly its
    /// kind and value, with the decided spellings of every holds and kind, and reads back the same.
    func testRoundTripWritesExactlyTheDecidedKeys() throws {
        let data = try JSONEncoder().encode(Self.everyKind)
        let object = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(Set(object.keys), ["name", "description", "holds", "caseInsensitive", "entries"])
        XCTAssertEqual(object["holds"] as? String, "paths")
        XCTAssertEqual(object["caseInsensitive"] as? Bool, true)
        let entries = try XCTUnwrap(object["entries"] as? [[String: Any]])
        XCTAssertEqual(entries.map { Set($0.keys) }, Array(repeating: ["kind", "value"], count: 9))
        XCTAssertEqual(entries.compactMap { $0["kind"] as? String }, [
            "literal", "subpath", "prefix", "suffix", "contains", "like", "home", "home_subpath", "home_prefix",
        ])
        XCTAssertEqual(try JSONDecoder().decode(IndicatorCollection.self, from: data), Self.everyKind)
        XCTAssertEqual(IndicatorCollection.Holds.allCases.map(\.rawValue),
                       ["paths", "processes", "fileTypes", "commandLines", "hosts", "other"])
        XCTAssertEqual(IndicatorCollection.Entry.Kind.allCases.count, 9)
        XCTAssertNil(Self.everyKind.problem)
    }

    /// One with only a name reads with an empty description, holding other values, minding case and with no entries,
    /// which its checks refuse. One without a name, with a kind or holds this build doesn't know, or with a value that
    /// isn't a string doesn't read.
    func testDefaultsAndRefusals() throws {
        let bare = try JSONDecoder().decode(IndicatorCollection.self, from: Data(#"{"name": "bare"}"#.utf8))
        XCTAssertEqual(bare, IndicatorCollection(name: "bare", description: "", holds: .other, caseInsensitive: false,
                                                 entries: []))
        XCTAssertEqual(bare.problem, "A collection has 1 to 1,000 entries, not 0.")
        for json in [#"{"entries": []}"#, #"{"name": "x", "holds": "files"}"#,
                     #"{"name": "x", "entries": [{"kind": "regex", "value": "a"}]}"#,
                     #"{"name": "x", "entries": [{"kind": "literal", "value": 7}]}"#,
                     #"{"name": "x", "entries": [{"kind": "literal"}]}"#] {
            XCTAssertThrowsError(try JSONDecoder().decode(IndicatorCollection.self, from: Data(json.utf8)), json)
        }
    }

    /// A key this build doesn't know, on the collection or on an entry, refuses it, naming the key: a newer build's
    /// key may change what it matches, so it's never read without it.
    func testAKeyItDoesntKnowRefusesIt() throws {
        let entries = #""entries": [{"kind": "subpath", "value": "/Library/LaunchAgents"}]"#
        XCTAssertNoThrow(try JSONDecoder().decode(IndicatorCollection.self,
                                                  from: Data(#"{"name": "x", \#(entries)}"#.utf8)))
        for (json, key) in [(#"{"name": "x", "imports": ["other_folders"], \#(entries)}"#, "imports"),
                            (#"{"name": "x", "entries": [{"kind": "literal", "value": "a", "negated": true}]}"#,
                             "negated")] {
            XCTAssertThrowsError(try JSONDecoder().decode(IndicatorCollection.self, from: Data(json.utf8)), json) {
                guard case DecodingError.dataCorrupted(let context) = $0 else { return XCTFail("\($0)") }
                XCTAssertTrue(context.debugDescription.contains("“\(key)”"), context.debugDescription)
            }
        }
    }

    // MARK: Name, description and entries

    /// A name is a lowercase letter, then lowercase letters, digits and underscores, 64 characters at most.
    func testNameRule() {
        for name in ["a", "a_1", "launch_folders", "x" + String(repeating: "y", count: 63)] {
            XCTAssertNil(IndicatorCollection(name: name, entries: [.init(.literal, "a")]).problem, name)
        }
        for name in ["", "A", "1a", "_a", "a-b", "a b", "café", "a.b", "$a"] {
            XCTAssertEqual(IndicatorCollection(name: name, entries: [.init(.literal, "a")]).problem,
                           "The collection name '\(name)' must be a lowercase letter, then lowercase letters, digits "
                           + "and underscores.", name)
        }
        XCTAssertEqual(IndicatorCollection(name: String(repeating: "a", count: 65), entries: [.init(.literal, "a")])
            .problem, "A collection's name is 64 characters at most.")
    }

    /// A description is 2 KiB at most, as an indicator's.
    func testDescriptionLimit() {
        var collection = IndicatorCollection(name: "a", description: String(repeating: "é", count: 1_024),
                                             entries: [.init(.literal, "a")])
        XCTAssertNil(collection.problem)
        collection.description += "a"
        XCTAssertEqual(collection.problem, "Its description is longer than 2 KiB.")
    }

    /// A collection has 1 to 1,000 entries.
    func testEntryCountEdges() {
        let entries = (0...1_000).map { IndicatorCollection.Entry(.literal, "value \($0)") }
        XCTAssertNil(IndicatorCollection(name: "a", entries: Array(entries.prefix(1))).problem)
        XCTAssertNil(IndicatorCollection(name: "a", entries: Array(entries.prefix(1_000))).problem)
        XCTAssertEqual(IndicatorCollection(name: "a", entries: entries).problem,
                       "A collection has 1 to 1,000 entries, not 1,001.")
        XCTAssertEqual(IndicatorCollection(name: "a", entries: []).problem,
                       "A collection has 1 to 1,000 entries, not 0.")
    }

    /// An entry listed twice is refused. The same value in two kinds isn't twice.
    func testDuplicateEntries() {
        XCTAssertEqual(IndicatorCollection(name: "a", entries: [.init(.suffix, ".sh"), .init(.literal, "x"),
                                                                 .init(.suffix, ".sh")]).problem,
                       #"It lists the suffix entry ".sh" twice."#)
        XCTAssertNil(IndicatorCollection(name: "a", entries: [.init(.suffix, ".sh"), .init(.contains, ".sh")]).problem)
    }

    /// Entries are told apart by their bytes, as the Security Extension compares values and the indicators
    /// repository's linter does: "Café" composed and decomposed are two entries, though `String` takes them as one.
    func testCanonicallyEqualSpellingsAreTwoEntries() {
        let composed = IndicatorCollection.Entry(.literal, "Caf\u{e9}")
        let decomposed = IndicatorCollection.Entry(.literal, "Cafe\u{301}")
        XCTAssertEqual(composed, decomposed, "String's == takes them as one")
        XCTAssertNil(IndicatorCollection(name: "names", entries: [composed, decomposed]).problem)
        XCTAssertEqual(IndicatorCollection(name: "names", entries: [composed, decomposed, composed]).problem,
                       #"It lists the literal entry "Café" twice."#)
    }

    // MARK: Values

    /// Every kind refuses an empty value and a control character, a line break, a tab, DEL and a C1 control
    /// included, and names the entry with its value escaped.
    func testEmptyValuesAndControlCharacters() {
        for kind in IndicatorCollection.Entry.Kind.allCases {
            XCTAssertEqual(problem(kind, ""), "A \(kind.rawValue) entry has no value.")
            for control in ["\u{0}", "\n", "\t", "\u{1F}", "\u{7F}", "\u{85}"] {
                let value = "/a\(control)b"
                XCTAssertEqual(problem(kind, value), "The \(kind.rawValue) entry \(IndicatorValue.literal(value[...])) "
                               + "has a control character.", kind.rawValue)
            }
        }
    }

    /// Each kind's value is held to what keeps every constant it expands to within the Security Extension's 1,024
    /// bytes: a subpath adds a slash, `home` and `home_prefix` add `/private/var/root/`, and `home_subpath` adds that
    /// and a slash. At its limit, the largest constant it expands to is exactly 1,024 bytes.
    func testByteLimitsPerKind() throws {
        let limits: [IndicatorCollection.Entry.Kind: Int] = [
            .literal: 1_024, .prefix: 1_024, .suffix: 1_024, .contains: 1_024, .like: 1_024, .subpath: 1_023,
            .home: 1_006, .homePrefix: 1_006, .homeSubpath: 1_005,
        ]
        XCTAssertEqual(Set(limits.keys), Set(IndicatorCollection.Entry.Kind.allCases))
        for (kind, limit) in limits {
            XCTAssertEqual(IndicatorCollection.Entry(kind, "a").maxValueBytes, limit, kind.rawValue)
            let longest = kind == .subpath ? "/" + String(repeating: "a", count: limit - 1)
                : String(repeating: "a", count: limit)
            XCTAssertNil(problem(kind, longest), kind.rawValue)
            XCTAssertEqual(problem(kind, longest + "a"),
                           "A \(kind.rawValue) entry's value is \(IndicatorCollection.grouped(limit + 1)) bytes. "
                           + "It's \(IndicatorCollection.grouped(limit)) at most.")
            let expanded = try IndicatorCollection(name: "c", entries: [.init(kind, longest)])
                .expansion(of: "target_path", any: false, flat: true)
            let parsed = try PredicateBridge.predicate(withFormat: expanded)
            XCTAssertEqual(Self.constants(of: parsed).map(\.utf8.count).max(), 1_024, kind.rawValue)
        }
        XCTAssertNil(problem(.literal, String(repeating: "é", count: 512)))
        XCTAssertNotNil(problem(.literal, String(repeating: "é", count: 512) + "a"))
    }

    /// A `like` value is printable ASCII that doesn't start with a space, without `?`, which the Security Extension's
    /// `LIKE` refuses, or `\`. `*` is its wildcard.
    func testLikeValues() {
        for value in ["*.plist", "/Library/*/com.*.plist", "a b", "~x"] { XCTAssertNil(problem(.like, value), value) }
        for value in ["a?b", #"a\b"#, "café", " a", "日本"] {
            XCTAssertEqual(problem(.like, value), "The like entry \(IndicatorValue.literal(value[...])) must be ASCII "
                           + #"without ? or \, which the Security Extension's LIKE refuses."#, value)
        }
    }

    /// `home` and `home_subpath` values are a path relative to a home folder in the same ASCII, without `*`, `?`, `\`
    /// or a slash at either end. A `home_prefix` value may end with a slash, as the linter allows.
    func testHomeValues() {
        for kind in [IndicatorCollection.Entry.Kind.home, .homeSubpath] {
            for value in [".ssh/id_rsa", "Library/LaunchAgents", "a"] { XCTAssertNil(problem(kind, value), value) }
            for value in ["/Library", "Library/", "Lib*", "a?b", #"a\b"#, "Café", " a"] {
                XCTAssertEqual(problem(kind, value), "The \(kind.rawValue) entry \(IndicatorValue.literal(value[...])) "
                               + #"must be a path relative to a home folder, in ASCII, without *, ?, \ or a slash at "#
                               + "either end.", value)
            }
        }
        for value in ["Library/", "Library/Application Support/Google", ".z"] {
            XCTAssertNil(problem(.homePrefix, value), value)
        }
        for value in ["/Library", "Lib*", "a?b", #"a\b"#, "Café"] {
            XCTAssertEqual(problem(.homePrefix, value), "The home_prefix entry \(IndicatorValue.literal(value[...])) "
                           + #"must be the start of a path relative to a home folder, in ASCII, without *, ?, \ or a "#
                           + "slash at its start.", value)
        }
    }

    /// A subpath is a folder's whole path without a slash at its end. Any other value may hold quotes, backslashes and
    /// any Unicode, which the expansion escapes.
    func testSubpathAndFreeValues() {
        for value in ["/Applications", "/a", "/Users/Shared/Café"] { XCTAssertNil(problem(.subpath, value), value) }
        for value in ["/", "Applications", "/Applications/", "a/b"] {
            XCTAssertEqual(problem(.subpath, value), "The subpath entry \(IndicatorValue.literal(value[...])) must "
                           + "be a folder's whole path, without a slash at its end.", value)
        }
        for kind in [IndicatorCollection.Entry.Kind.literal, .prefix, .suffix, .contains] {
            for value in [#"a"b"#, #"c\"#, "日本", " leading", "?*"] { XCTAssertNil(problem(kind, value), value) }
        }
    }

    /// - Parameter predicate: A parsed predicate of comparisons, compounds and sets of constants.
    /// - Returns: Every string constant it compares with, in order.
    static func constants(of predicate: NSPredicate) -> [String] {
        switch predicate {
        case let compound as NSCompoundPredicate:
            return compound.subpredicates.flatMap { constants(of: $0 as! NSPredicate) }
        case let comparison as NSComparisonPredicate:
            let right = comparison.rightExpression
            if right.expressionType == .constantValue { return [right.constantValue as? String].compactMap { $0 } }
            return (right.constantMembers ?? []).compactMap { $0 as? String }
        default:
            return []
        }
    }
}
