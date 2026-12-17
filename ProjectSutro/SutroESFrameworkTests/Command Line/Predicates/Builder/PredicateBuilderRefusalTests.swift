//
//  PredicateBuilderRefusalTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - What the builder refuses
/// Pins what stays in the text, each with the one short line the field shows: what no row or group shows exactly,
/// what doesn't parse, and an empty predicate that isn't new. A refused predicate keeps Builder off, however it's
/// asked for, and a real editor with the builder's templates can't show it exactly either, so the check and the
/// templates agree both ways.
@MainActor
final class PredicateBuilderRefusalTests: XCTestCase {
    /// Each refused text, and why.
    private static let refused: [(text: String, reason: String)] = [
        (#"ANY process.signing_id == "-c""#, "The builder can't show ANY."),
        (#"ALL event.exec.args BEGINSWITH "-""#, "The builder can't show ALL."),
        (#"SUBQUERY(event.exec.args, $a, $a == "-c").@count > 0"#, "The builder can't show SUBQUERY."),
        ("event.exec.args.@sum > 2", "The builder can't show @sum."),
        ("event.exec.@count > 2", "The builder can't show @count."),
        (#"lowercase(process.signing_id) == "x""#, "The builder can't show a function."),
        (#"process.signing_id == lowercase("X")"#, "The builder can't show a function."),
        ("process.executable.path == process.ppid",
         "The builder can't show process.executable.path compared with process.ppid, which holds a number."),
        ("process.executable.path CONTAINS process.signing_id", "The builder can't show CONTAINS with a key."),
        (#""/bin/sh" == process.executable.path"#, "The builder shows a key path on the left of each comparison."),
        (#"process.executable.path IN {"a", process.signing_id}"#, "The builder shows a set of constants only."),
        ("TRUEPREDICATE", "The builder can't show TRUEPREDICATE."),
        ("process.process_age_ms BETWEEN {1, 5}", "The builder can't show BETWEEN."),
        (#"process.executable.path < "a""#, "The builder can't show < on text."),
        ("process.process_age_ms CONTAINS 5", "The builder can't show CONTAINS on a number."),
        ("event.exec.target.is_adhoc_signed > NO", "The builder can't show > on YES or NO."),
        ("process.executable.path == $launch_folders", "The builder can't show == with a collection."),
        (#"process.executable.path CONTAINS {"a"}"#, "The builder can't show CONTAINS with a set."),
        ("process.executable.path CONTAINS nil", "The builder can't show CONTAINS with nil."),
        (#"process.executable.path ==[n] "a""#, "The builder shows [c] and [d] only."),
        (#"process.process_age_ms == "5""#, "The builder can't show process.process_age_ms compared with text."),
        ("event.exec.target.is_adhoc_signed == 2", "The builder can't show event.exec.target.is_adhoc_signed "
         + "compared with a number."),
        (#"process.executable.path == 5"#, "The builder can't show process.executable.path compared with a number."),
        (#"someone.own_key IN {1, "a"}"#, "The builder can't show someone.own_key compared with that value."),
        (#"process.signing_id == "a" AND (ANY process.signing_id == "-c" OR process.signing_id == nil)"#,
         "The builder can't show ANY."),
        (#"NOT ANY process.signing_id == "-c""#, "The builder can't show ANY."),
        ("", "The builder doesn't show an empty predicate."),
        (" \n\t", "The builder doesn't show an empty predicate."),
        ("process.executable.path ==", "The builder needs a predicate that parses."),
        (#"process.executable.path == "/bin/sh"#, "The builder needs a predicate that parses."),
        ("process.executable.path == 'a' AND", "The builder needs a predicate that parses."),
    ]

    /// Each refused text says why, opens in the text with Builder off, and isn't shown exactly by a real editor.
    func testRefusals() {
        for (text, reason) in Self.refused {
            guard case .failure(let refusal) = PredicateBuilder.read(text) else {
                XCTFail("The builder took \(text)")
                continue
            }
            XCTAssertEqual(refusal.description, reason, text)
            guard !text.isEmpty else { continue }
            var mode = PredicateEditorMode(text: text)
            XCTAssertEqual(mode.mode, .text, text)
            XCTAssertEqual(mode.refusal?.description, reason, text)
            mode.select(.builder, text: text)
            XCTAssertEqual(mode.mode, .text, text)
            if !PredicateText.endsInsideQuote(text),
               let parsed = try? PredicateBridge.predicate(withFormat: PredicateText.comparingBooleans(text)) {
                XCTAssertFalse(PredicateBuilder.show(parsed, in: builderEditor()), text)
            }
        }
    }

    /// `NOT` of what no row shows as one operator is a None group of it, and `NOT` of an `OR` is a None group of the
    /// `OR`'s predicates. `NOT` of an `OR` of one predicate would read back as `NOT` of that predicate alone, so only
    /// a predicate built in code, which no text parses to, is refused for it.
    func testNoneGroups() throws {
        for text in [#"NOT process.executable.path == "/bin/sh""#,
                     #"NOT (process.signing_id == "a" OR process.signing_id == "b")"#,
                     #"NOT (process.signing_id == "a" AND NOT (process.signing_id == "b" "#
                        + "OR process.signing_id == nil))",
                     #"NOT process.executable.path CONTAINS "sh""#] {
            XCTAssertNil(PredicateBuilder.refusal(of: try indicatorPredicate(text)), text)
        }
        let alone = try indicatorPredicate("process.signing_id == nil")
        let one = NSCompoundPredicate(orPredicateWithSubpredicates: [alone])
        let notOne = NSCompoundPredicate(notPredicateWithSubpredicate: one)
        XCTAssertEqual(PredicateBuilder.refusal(of: notOne)?.description,
                       "The builder can't show NOT of an OR of one predicate.")
        XCTAssertFalse(PredicateBuilder.show(notOne, in: builderEditor()))
        let empty = NSCompoundPredicate(andPredicateWithSubpredicates: [])
        XCTAssertEqual(PredicateBuilder.refusal(of: empty)?.description, "The builder can't show an empty group.")
    }

    /// A new predicate opens in the builder as one blank row. Once it's been typed into, an empty one is refused,
    /// unless the builder wrote it.
    func testEmptyPredicates() {
        var new = PredicateEditorMode(text: "")
        XCTAssertEqual(new.mode, .builder)
        XCTAssertNil(new.loaded)
        new.select(.text, text: "")
        XCTAssertNil(new.refusal)
        new.textChanged("process.signing_id == nil")
        new.textChanged("")
        XCTAssertEqual(new.refusal?.description, "The builder doesn't show an empty predicate.")
        new.select(.builder, text: "")
        XCTAssertEqual(new.mode, .text)

        var cleared = PredicateEditorMode(text: "process.signing_id == nil")
        XCTAssertEqual(cleared.edited(nil), "")
        cleared.textChanged("")
        cleared.select(.text, text: "")
        XCTAssertNil(cleared.refusal)
        cleared.select(.builder, text: "")
        XCTAssertEqual(cleared.mode, .builder)
        XCTAssertNil(cleared.loaded)
    }
}
