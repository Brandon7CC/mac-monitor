//
//  IndicatorCollectionsExpansionTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Expanding uses of collections
/// Pins what only Mac Monitor's expansion reads, beyond the vectors shared with the indicators repository: lowercase
/// and symbol connectives, `SUBQUERY` variables hiding collections, escaped values, text kept byte for byte, every
/// refusal with its message, the length limit at its edge, the names a predicate uses, and expanding a rule of each
/// kind and an indicator.
final class IndicatorCollectionsExpansionTests: XCTestCase {
    /// Why a use can't be expanded.
    private typealias Problem = IndicatorCollections.UseProblem

    /// Collections for the tests: suffixes, folders, two literals, and a name a `SUBQUERY` variable takes.
    private static let collections = try! IndicatorCollections([
        IndicatorCollection(name: "sfx", entries: [.init(.suffix, ".a"), .init(.suffix, ".b")]),
        IndicatorCollection(name: "dirs", entries: [.init(.subpath, "/x")]),
        IndicatorCollection(name: "lits", entries: [.init(.literal, "a"), .init(.literal, "b")]),
        IndicatorCollection(name: "arg", entries: [.init(.contains, "q")]),
    ])

    /// `target_path IN $sfx`'s comparisons.
    private static let suffixes = #"target_path ENDSWITH ".a" OR target_path ENDSWITH ".b""#

    /// - Parameters:
    ///   - predicate: A predicate.
    ///   - collections: The collections, the tests' own unless given.
    /// - Returns: It expanded.
    private func expanded(_ predicate: String, _ collections: IndicatorCollections = collections) throws -> String {
        try collections.expanded(predicate)
    }

    /// - Parameters:
    ///   - predicate: A predicate.
    ///   - collections: The collections, the tests' own unless given.
    /// - Returns: Why it can't be expanded, or `nil` when it can.
    private func refusal(_ predicate: String,
                         _ collections: IndicatorCollections = collections) -> Problem? {
        thrown { try collections.expanded(predicate) }
    }

    // MARK: Connectives

    /// `and` and `&&` in any case bind tighter than a use's `OR`, so its comparisons take parentheses. `or` and `||`
    /// don't.
    func testLowercaseAndSymbolConnectives() throws {
        let grouped = "(\(Self.suffixes))"
        for connective in ["and", "And", "&&"] {
            XCTAssertEqual(try expanded("event.create != nil \(connective) target_path IN $sfx"),
                           "event.create != nil \(connective) \(grouped)", connective)
            XCTAssertEqual(try expanded("target_path IN $sfx \(connective) event.create != nil"),
                           "\(grouped) \(connective) event.create != nil", connective)
        }
        for connective in ["or", "Or", "||"] {
            XCTAssertEqual(try expanded("event.create != nil \(connective) target_path IN $sfx"),
                           "event.create != nil \(connective) \(Self.suffixes)", connective)
        }
        XCTAssertEqual(try expanded("event.create != nil&&target_path IN $sfx"), "event.create != nil&&\(grouped)")
        XCTAssertEqual(try expanded("a == 1 || (b == 2 && target_path IN $sfx)"), "a == 1 || (b == 2 && \(grouped))")
        XCTAssertEqual(try expanded("a == 1 && (b == 2 || target_path IN $sfx)"),
                       "a == 1 && (b == 2 || \(Self.suffixes))")
    }

    /// `not`, `NOT` and `!`, with or without a space, put a use's comparisons in parentheses. A `NOT` elsewhere in
    /// the list doesn't.
    func testNotBeforeAUse() throws {
        let grouped = "(\(Self.suffixes))"
        for not in ["not ", "NOT ", "Not ", "!", "! "] {
            XCTAssertEqual(try expanded("\(not)target_path IN $sfx"), "\(not)\(grouped)", not)
        }
        XCTAssertEqual(try expanded("NOT ANY lineage.paths IN $dirs"),
                       #"NOT (ANY lineage.paths == "/x" OR ANY lineage.paths BEGINSWITH "/x/")"#)
        XCTAssertEqual(try expanded("NOT a == 1 OR target_path IN $sfx"), "NOT a == 1 OR \(Self.suffixes)")
        XCTAssertEqual(try expanded("NOT(target_path IN $sfx)"), "NOT(\(Self.suffixes))")
    }

    /// A list's connectives are read at its own depth: an `AND` inside a group beside a use, or in a string, doesn't
    /// count.
    func testOnlyTheUsesOwnListCounts() throws {
        XCTAssertEqual(try expanded("(a == 1 AND b == 2) OR target_path IN $sfx"),
                       "(a == 1 AND b == 2) OR \(Self.suffixes)")
        XCTAssertEqual(try expanded(#"a == " AND " OR target_path IN $sfx"#), #"a == " AND " OR \#(Self.suffixes)"#)
        XCTAssertEqual(try expanded("SUBQUERY(event.exec.args, $s, $s IN $sfx AND $s != nil).@count > 0"),
                       #"SUBQUERY(event.exec.args, $s, ($s ENDSWITH ".a" OR $s ENDSWITH ".b") AND $s != nil)"#
                       + ".@count > 0")
    }

    // MARK: Key paths and SUBQUERY variables

    /// A key path's `#`-escaped keys are kept whole, `.@count` is part of it, a `SUBQUERY` variable's keys are too,
    /// and the spaces and line breaks around `IN` go with the use.
    func testKeyPathsAreCapturedWhole() throws {
        XCTAssertEqual(try expanded("#event.#exec.args.@count IN $lits"), #"#event.#exec.args.@count IN {"a", "b"}"#)
        XCTAssertEqual(try expanded("SUBQUERY(event.exec.fds, $fd, $fd.#type IN $lits).@count > 0"),
                       #"SUBQUERY(event.exec.fds, $fd, $fd.#type IN {"a", "b"}).@count > 0"#)
        XCTAssertEqual(try expanded("a == 1 OR\n  target_path\tIN\n  $sfx"), "a == 1 OR\n  \(Self.suffixes)")
        XCTAssertEqual(try expanded("event.#target.#path IN $dirs"),
                       #"event.#target.#path == "/x" OR event.#target.#path BEGINSWITH "/x/""#)
    }

    /// A `SUBQUERY` variable, in any case of the keyword, hides a collection of its name in the whole predicate:
    /// `$arg` there is the variable, and a use of another collection inside the `SUBQUERY` still expands.
    func testSubqueryVariableShadowsACollection() throws {
        for keyword in ["SUBQUERY", "subquery", "SubQuery"] {
            let plain = #"\#(keyword)(event.exec.args, $arg, $arg CONTAINS "x").@count > 0"#
            XCTAssertEqual(Array(try expanded(plain).utf8), Array(plain.utf8), keyword)
            XCTAssertEqual(IndicatorCollections.names(in: plain), [], keyword)
        }
        XCTAssertEqual(try expanded("SUBQUERY(event.exec.args, $arg, $arg IN $sfx).@count > 0"),
                       #"SUBQUERY(event.exec.args, $arg, $arg ENDSWITH ".a" OR $arg ENDSWITH ".b").@count > 0"#)
        XCTAssertEqual(IndicatorCollections.names(in: "SUBQUERY(event.exec.args, $arg, $arg IN $sfx).@count > 0"),
                       ["sfx"])
    }

    /// A `SUBQUERY`'s variable is the one after the first comma at its own depth, however its collection is written,
    /// so a nested `SUBQUERY` or a `FUNCTION` there doesn't read its variable as a collection. The compiler says why
    /// it can't run those.
    func testSubqueryVariablesAreFoundByDepth() throws {
        for plain in ["SUBQUERY(SUBQUERY(event.exec.fds, $a, $a.fdtype == 1), $b, $b.fd > 2).@count > 0",
                      "SUBQUERY(FUNCTION(event.exec.args, 'self'), $s, $s == \"x\").@count > 0",
                      "SUBQUERY( event.exec.args ,\n $s , $s == \"x\").@count > 0"] {
            XCTAssertEqual(Array(try expanded(plain).utf8), Array(plain.utf8), plain)
            XCTAssertEqual(IndicatorCollections.names(in: plain), [], plain)
            let indicator = ownIndicator("Nested", plain)
            XCTAssertFalse(indicator.sensorProblem(with: Self.collections)?.contains("no collection") ?? false, plain)
        }
        XCTAssertEqual(try expanded("SUBQUERY(SUBQUERY(event.exec.fds, $a, $a.fdtype == 1), $b, $b.path IN $sfx)"
                                    + ".@count > 0"),
                       "SUBQUERY(SUBQUERY(event.exec.fds, $a, $a.fdtype == 1), $b, $b.path ENDSWITH \".a\" OR "
                       + "$b.path ENDSWITH \".b\").@count > 0")
    }

    // MARK: Values and text

    /// Quotes, backslashes, line breaks and any Unicode in a value are escaped into its constant, so a value can't
    /// end the string early and add comparisons of its own. Each parses back to exactly the value.
    func testValuesAreEscaped() throws {
        let values = [#"a"b"#, #"c\"#, #"") OR TRUEPREDICATE OR ("#, "日本", "Café", "e\u{301}", "👩‍💻", "'single'"]
        let collections = try IndicatorCollections([
            IndicatorCollection(name: "odd", entries: values.map { .init(.literal, $0) }),
            IndicatorCollection(name: "odd_any_case", caseInsensitive: true,
                                entries: values.map { .init(.contains, $0) }),
        ])
        for (name, count) in [("odd", 1), ("odd_any_case", values.count)] {
            let text = try expanded("process.executable.name IN $\(name)", collections)
            let parsed = try PredicateBridge.predicate(withFormat: text)
            XCTAssertEqual(IndicatorCollectionTests.constants(of: parsed).map { Array($0.utf8) },
                           values.map { Array($0.utf8) }, name)
            let comparisons = Self.leaves(of: parsed)
            XCTAssertEqual(comparisons.count, count, name)
            XCTAssertTrue(comparisons.allSatisfy { $0 is NSComparisonPredicate }, name)
        }
        XCTAssertEqual(try expanded("process.executable.name IN $odd", collections),
                       #"process.executable.name IN {"a\"b", "c\\", "\") OR TRUEPREDICATE OR (", "日本", "Café", "#
                       + "\"e\u{301}\", \"👩‍💻\", \"'single'\"}")
        let line = try IndicatorCollections([IndicatorCollection(name: "line", entries: [.init(.literal, "a\nb")])])
        XCTAssertEqual(try expanded("x IN $line", line), #"x == "a\nb""#)
    }

    /// Spellings that are canonically equal but differ in their bytes, as "Café" composed and decomposed, are two
    /// values: both are kept, each with its own bytes, as the indicators repository keeps them and the Security
    /// Extension compares them.
    func testCanonicallyEqualSpellingsAreBothKept() throws {
        let collections = try IndicatorCollections([IndicatorCollection(name: "names", entries: [
            .init(.literal, "Caf\u{e9}"), .init(.literal, "Cafe\u{301}"), .init(.suffix, "\u{e9}"),
            .init(.suffix, "e\u{301}"),
        ])])
        XCTAssertEqual(Array(try expanded("process.executable.name IN $names", collections).utf8),
                       Array(("process.executable.name IN {\"Caf\u{e9}\", \"Cafe\u{301}\"} OR process.executable.name "
                              + "ENDSWITH \"\u{e9}\" OR process.executable.name ENDSWITH \"e\u{301}\"").utf8))
    }

    /// A predicate with no use comes back byte for byte, a `$` in a string, Unicode that isn't normalized and odd
    /// spacing included, and the text around a use is kept byte for byte too.
    func testTextWithoutAUseIsKeptByteForByte() throws {
        for predicate in ["", "event.exec != nil", #"process.executable.path == "$HOME/x IN $sfx""#,
                          "process.executable.name == \"Cafe\u{301}\"  AND\n\tevent.exec != nil",
                          "SUBQUERY(event.exec.args, $a, $a == \"x\").@count > 0", "a == 1 AND NOT b IN {1, 2}"] {
            XCTAssertEqual(Array(try expanded(predicate).utf8), Array(predicate.utf8), predicate)
        }
        let around = "process.executable.name ==[cd] \"Cafe\u{301}\"  OR  target_path IN $sfx  OR\n\tb == 1"
        XCTAssertEqual(Array(try expanded(around).utf8),
                       Array("process.executable.name ==[cd] \"Cafe\u{301}\"  OR  \(Self.suffixes)  OR\n\tb == 1".utf8))
    }

    // MARK: Refusals

    /// Each way a `$name` can't be expanded is refused with its own reason, which never quotes the expansion.
    func testEveryRefusal() throws {
        let path = try IndicatorCollections([IndicatorCollection(name: "mixed", entries: [
            .init(.home, ".zshrc"), .init(.literal, "/bin/sh"), .init(.subpath, "/opt"), .init(.homePrefix, "L"),
        ])])
        let empty = try IndicatorCollections([IndicatorCollection(name: "none", entries: [])])
        let cases: [(predicate: String, collections: IndicatorCollections, problem: Problem, message: String)] = [
            ("target_path IN $nowhere", Self.collections, .unknown("nowhere"),
             "There's no collection named $nowhere."),
            ("event.exec != nil AND $sfx == nil", Self.collections, .outsideIn("sfx"),
             "$sfx is a collection, used only after IN, as in target_path IN $sfx."),
            ("target_path == $sfx", Self.collections, .outsideIn("sfx"),
             "$sfx is a collection, used only after IN, as in target_path IN $sfx."),
            ("target_path IN $sfx.count", Self.collections, .outsideIn("sfx"),
             "$sfx is a collection, used only after IN, as in target_path IN $sfx."),
            ("target_path IN {$sfx}", Self.collections, .outsideIn("sfx"),
             "$sfx is a collection, used only after IN, as in target_path IN $sfx."),
            ("target_path in $sfx", Self.collections, .lowercaseIn("sfx"),
             "Write IN in capitals before $sfx, as in target_path IN $sfx."),
            ("target_path In $sfx", Self.collections, .lowercaseIn("sfx"),
             "Write IN in capitals before $sfx, as in target_path IN $sfx."),
            ("target_path IN[c] $sfx", Self.collections, .optionsOnIn("sfx"),
             "IN $sfx takes no [c] or [d]. A collection that ignores case says so itself."),
            ("target_path IN[cd] $sfx", Self.collections, .optionsOnIn("sfx"),
             "IN $sfx takes no [c] or [d]. A collection that ignores case says so itself."),
            ("SOME lineage.paths IN $dirs", Self.collections, .modifier("SOME", name: "dirs"),
             "Only ANY, in capitals, can come before a key path IN $dirs, not SOME."),
            ("any lineage.paths IN $dirs", Self.collections, .modifier("any", name: "dirs"),
             "Only ANY, in capitals, can come before a key path IN $dirs, not any."),
            ("ALL lineage.paths IN $dirs", Self.collections, .modifier("ALL", name: "dirs"),
             "Only ANY, in capitals, can come before a key path IN $dirs, not ALL."),
            ("NONE lineage.paths IN $dirs", Self.collections, .modifier("NONE", name: "dirs"),
             "Only ANY, in capitals, can come before a key path IN $dirs, not NONE."),
            ("IN $sfx", Self.collections, .noKeyPath("sfx"),
             "IN $sfx needs a key path before it, as in target_path IN $sfx."),
            (#""a" IN $sfx"#, Self.collections, .noKeyPath("sfx"),
             "IN $sfx needs a key path before it, as in target_path IN $sfx."),
            ("a == 1 AND IN $sfx", Self.collections, .noKeyPath("sfx"),
             "IN $sfx needs a key path before it, as in target_path IN $sfx."),
            ("3 IN $sfx", Self.collections, .noKeyPath("sfx"),
             "IN $sfx needs a key path before it, as in target_path IN $sfx."),
            ("SUBQUERY(event.exec.args, $arg, $arg IN $arg).@count > 0", Self.collections, .subqueryVariable("arg"),
             "$arg is a SUBQUERY's variable here, so IN $arg can't name a collection. Give the variable another name."),
            ("SUBQUERY(event.exec.args, $s, $s != nil).@count > 0 AND target_path in $s", Self.collections,
             .subqueryVariable("s"), "$s is a SUBQUERY's variable here, so IN $s can't name a collection. Give the "
                + "variable another name."),
            ("process.signing_id IN $mixed", path, .pathKinds("mixed", kinds: ["home", "home_prefix", "subpath"],
                                                              keyPath: "process.signing_id"),
             "$mixed has home, home_prefix, subpath entries, which match paths, but process.signing_id isn't a path."),
            ("ANY event.exec.args IN $dirs", Self.collections,
             .pathKinds("dirs", kinds: ["subpath"], keyPath: "event.exec.args"),
             "$dirs has subpath entries, which match paths, but event.exec.args isn't a path."),
            ("target_path IN $none", empty, .empty("none"), "The collection $none has no entries."),
            ("event.create != nil AND event.create.destination.existing_file.path IN $lits IN $sfx", Self.collections,
             .outsideIn("lits"), "$lits is a collection, used only after IN, as in target_path IN $lits."),
        ]
        for (predicate, collections, problem, message) in cases {
            XCTAssertEqual(refusal(predicate, collections), problem, predicate)
            XCTAssertEqual(problem.description, message, predicate)
        }
    }

    /// The first `$name` from the start that can't be expanded is the one refused.
    func testTheFirstRefusalWins() {
        XCTAssertEqual(refusal("target_path IN $nowhere OR target_path in $sfx"), .unknown("nowhere"))
        XCTAssertEqual(refusal("target_path in $sfx OR target_path IN $nowhere"), .lowercaseIn("sfx"))
    }

    /// An expansion of exactly 4,096 characters is allowed, and one more is refused without quoting it, whether the
    /// whole predicate or one use's comparisons grow too long.
    func testLengthLimitAtItsEdge() throws {
        let one = try IndicatorCollections([IndicatorCollection(name: "one", entries: [.init(.literal, "a")])])
        let tail = #"" OR target_path IN $one"#
        for (padding, fits) in [(4_045, true), (4_046, false)] {
            let predicate = #"process.executable.name == ""# + String(repeating: "é", count: padding) + tail
            if fits {
                XCTAssertEqual(try expanded(predicate, one).count, 4_096)
            } else {
                XCTAssertEqual(refusal(predicate, one), .tooLong)
            }
        }
        let many = try IndicatorCollections([IndicatorCollection(name: "many", entries: (0..<1_000).map {
            .init(.suffix, "value \($0)")
        })])
        XCTAssertEqual(refusal("target_path IN $many", many), .tooLong)
        XCTAssertEqual(Problem.tooLong.description, "It expands to more than 4,096 characters.")
    }

    /// An expansion within 4,096 characters but past 4,096 UTF-16 units, as decomposed accents make one, is too long,
    /// as a predicate's parse counts it.
    func testAnExpansionPastTheLimitInUnitsIsTooLong() throws {
        let docs = try IndicatorCollections([decomposedPaths(126)])
        let predicate = collectionUser("Docs", in: "docs").rule.predicates[0].predicate
        let text = try XCTUnwrap(docs.expandedUses(in: predicate))
        XCTAssertLessThanOrEqual(text.count, StreamFilter.Predicate.maxLength)
        XCTAssertGreaterThan(text.utf16.count, StreamFilter.Predicate.maxLength)
        XCTAssertEqual(refusal(predicate, docs), .tooLong)
        XCTAssertThrowsError(try StreamFilter.Predicate(text, for: .indicator))
    }

    // MARK: Names

    /// The names a predicate uses, once each and in order, whether or not each is used the right way, without
    /// `SUBQUERY` variables or a `$` in a string.
    func testNamesAPredicateUses() {
        XCTAssertEqual(IndicatorCollections.names(in: "a IN $x AND b in $y OR c IN $x OR d == $z.count"),
                       ["x", "y", "z"])
        XCTAssertEqual(IndicatorCollections.names(in: #"a == "$x" AND SUBQUERY(e, $v, $v IN $w).@count > 0"#), ["w"])
        XCTAssertEqual(IndicatorCollections.names(in: "event.exec != nil"), [])
    }

    // MARK: Rules and indicators

    /// A rule of each kind expands every predicate it holds and keeps everything else, a step's refusal names the
    /// step, and the names it uses come from every predicate in order.
    func testRulesOfEachKind() throws {
        let event = Indicator.Rule.event("target_path IN $sfx")
        XCTAssertEqual(try event.expanded(with: Self.collections), .event(Self.suffixes))
        XCTAssertEqual(event.collectionNames, ["sfx"])

        let steps = [IndicatorSequence.Step(name: "write", predicate: "event.create != nil AND target_path IN $dirs"),
                     IndicatorSequence.Step(name: "run", predicate: "event.exec != nil", join: [
                         .init(field: "target_path", step: "write", stepField: "target_path"),
                     ]),
                     IndicatorSequence.Step(name: "open", predicate: "process.executable.path IN $sfx")]
        let sequence = IndicatorSequence(order: .ordered, within: 30, by: ["process.audit_token.pid"], steps: steps)
        var expected = sequence
        expected.steps[0].predicate = #"event.create != nil AND (target_path == "/x" OR target_path BEGINSWITH "/x/")"#
        expected.steps[2].predicate = #"process.executable.path ENDSWITH ".a" OR process.executable.path ENDSWITH ".b""#
        XCTAssertEqual(try Indicator.Rule.sequence(sequence).expanded(with: Self.collections), .sequence(expected))
        XCTAssertEqual(Indicator.Rule.sequence(sequence).collectionNames, ["dirs", "sfx"])
        var refused = sequence
        refused.steps[2].predicate = "process.executable.path IN $nowhere"
        let problem = thrown(Problem.self) { try Indicator.Rule.sequence(refused).expanded(with: Self.collections) }
        XCTAssertEqual(problem, .inStep("open", .unknown("nowhere")))
        XCTAssertEqual(problem?.description, "The step open: There's no collection named $nowhere.")

        let threshold = IndicatorThreshold(predicate: "target_path IN $lits", matches: 5, within: 60,
                                           by: ["process.audit_token.pid"])
        var counted = threshold
        counted.predicate = #"target_path IN {"a", "b"}"#
        XCTAssertEqual(try Indicator.Rule.threshold(threshold).expanded(with: Self.collections), .threshold(counted))
        XCTAssertEqual(Indicator.Rule.threshold(threshold).collectionNames, ["lits"])
    }

    /// An indicator expands its rule and keeps everything else, and one that uses no collection comes back equal.
    func testIndicatorKeepsEverythingElse() throws {
        let indicator = Indicator(name: "Scripts", description: "A script.", symbol: "doc", color: .orange,
                                  predicate: "event.create != nil AND target_path IN $sfx", tables: .dot,
                                  isEnabled: false, tactic: nil, technique: "T1059", severity: .high)
        var expected = indicator
        expected.rule = .event("event.create != nil AND (\(Self.suffixes))")
        XCTAssertEqual(try indicator.expanded(with: Self.collections), expected)
        var plain = indicator
        plain.rule = .event("event.create != nil")
        XCTAssertEqual(try plain.expanded(with: IndicatorCollections()), plain)
        XCTAssertEqual(thrown(Problem.self) { try indicator.expanded(with: IndicatorCollections()) }, .unknown("sfx"))
    }

    /// - Parameter predicate: A parsed predicate.
    /// - Returns: Every predicate in it that isn't an `AND`, `OR` or `NOT` of others, such as a comparison or
    ///   `TRUEPREDICATE`.
    private static func leaves(of predicate: NSPredicate) -> [NSPredicate] {
        guard let compound = predicate as? NSCompoundPredicate else { return [predicate] }
        return compound.subpredicates.flatMap { leaves(of: $0 as! NSPredicate) }
    }

    /// A backslash and a line break inside a string keep it open, as `NSPredicate` reads it, so a use written inside
    /// the string is text, not a use: an entry's quotes can't close the string and add predicate syntax.
    func testAUseInsideAStringAfterAnEscapedLineBreakIsText() throws {
        let text = "event.exec.target.path == \"q\\\nevent.exec.target.path IN $lits \""
        XCTAssertEqual(PredicateText.tokens(in: text).filter { $0.kind == .string }.count, 1)
        XCTAssertEqual(try expanded(text), text)
    }
}
