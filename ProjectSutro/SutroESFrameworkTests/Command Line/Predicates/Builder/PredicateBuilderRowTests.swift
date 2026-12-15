//
//  PredicateBuilderRowTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
import AppKit
@testable import SutroESFramework


// MARK: - Builder rows
/// Pins each row the builder shows: every operator on text, numbers and YES or NO, `NOT` of one comparison as one
/// operator, `[c]` and `[d]`, sets, collections, `nil`, an array's key, and a key no schema knows. Each is read from
/// its text, shown in a real editor, read back as the same predicate, and written as text that parses to it again.
@MainActor
final class PredicateBuilderRowTests: XCTestCase {
    private typealias Value = PredicateBuilderRow.Value

    /// Each operator, as its row shows it.
    private static let rows: [(text: String, title: String, value: Value, options: NSComparisonPredicate.Options)] = [
        (#"process.executable.path == "/bin/sh""#, "is", .text("/bin/sh"), []),
        (#"process.executable.path ==[c] "/bin/SH""#, "is", .text("/bin/SH"), [.caseInsensitive]),
        (#"process.executable.path != "/bin/sh""#, "is not", .text("/bin/sh"), []),
        (#"process.executable.path == """#, "is", .text(""), []),
        (#"process.executable.path CONTAINS[c] "tmp""#, "contains", .text("tmp"), [.caseInsensitive]),
        (#"NOT process.executable.path CONTAINS[cd] "tmp""#, "does not contain", .text("tmp"),
         [.caseInsensitive, .diacriticInsensitive]),
        (#"process.signing_id BEGINSWITH[d] "com.apple.""#, "begins with", .text("com.apple."),
         [.diacriticInsensitive]),
        (#"NOT process.signing_id BEGINSWITH "com.apple.""#, "does not begin with", .text("com.apple."), []),
        (#"process.executable.path ENDSWITH "/osascript""#, "ends with", .text("/osascript"), []),
        (#"NOT process.executable.path ENDSWITH "/osascript""#, "does not end with", .text("/osascript"), []),
        (#"process.executable.path LIKE "*/tmp/*""#, "is like", .text("*/tmp/*"), []),
        (#"NOT process.executable.path LIKE[c] "*/tmp/*""#, "is not like", .text("*/tmp/*"), [.caseInsensitive]),
        (#"process.executable.path MATCHES "^/tmp/.*$""#, "matches", .text("^/tmp/.*$"), []),
        (#"NOT process.executable.path MATCHES "^/tmp/.*$""#, "does not match", .text("^/tmp/.*$"), []),
        ("process.process_age_ms == 5", "is", .text("5"), []),
        ("process.process_age_ms != -5", "is not", .text("-5"), []),
        ("process.process_age_ms < 1000", "is less than", .text("1000"), []),
        ("process.process_age_ms <= 1.5", "is at most", .text("1.5"), []),
        ("process.process_age_ms > 1000", "is greater than", .text("1000"), []),
        ("process.process_age_ms >= 1000", "is at least", .text("1000"), []),
        ("process.process_age_ms > 9007199254740993", "is greater than", .text("9007199254740993"), []),
        ("process.process_age_ms > 0.5", "is greater than", .text("0.5"), []),
        (#"process.executable.path IN {"/bin/sh", "", "/bin/zsh"}"#, "is in", .set(["/bin/sh", "", "/bin/zsh"]), []),
        (#"process.executable.path IN[c] {"/bin/sh"}"#, "is in", .set(["/bin/sh"]), [.caseInsensitive]),
        (#"NOT process.executable.path IN {"/bin/sh"}"#, "is not in", .set(["/bin/sh"]), []),
        ("process.process_age_ms IN {1, 2}", "is in", .set(["1", "2"]), []),
        ("process.executable.path IN $launch_folders", "is in collection", .collection("launch_folders"), []),
        ("NOT process.executable.path IN $program_names", "is not in collection", .collection("program_names"), []),
        ("process.signing_id == nil", "is nil", .none, []),
        ("process.signing_id != nil", "is not nil", .none, []),
        ("process.process_age_ms == nil", "is nil", .none, []),
        ("event.exec.target.is_adhoc_signed == YES", "is", .boolean(true), []),
        ("event.exec.target.is_adhoc_signed", "is", .boolean(true), []),
        ("event.exec.target.is_adhoc_signed == NO", "is", .boolean(false), []),
        ("event.exec.target.is_adhoc_signed != YES", "is not", .boolean(true), []),
        ("event.exec.target.is_adhoc_signed == 1", "is", .boolean(true), []),
        (#"event.exec.args CONTAINS "-c""#, "contains", .text("-c"), []),
        (#"lineage.parent.executable.path ENDSWITH "/sh""#, "ends with", .text("/sh"), []),
        ("someone.own_key == 5", "is", .text("5"), []),
        (#"someone.own_key == "five""#, "is", .text("five"), []),
        ("process.signing_id ==[cd] \"R\u{E9}sum\u{E9}\"", "is", .text("R\u{E9}sum\u{E9}"),
         [.caseInsensitive, .diacriticInsensitive]),
        ("process.signing_id == \"Re\u{301}sume\u{301}\"", "is", .text("Re\u{301}sume\u{301}"), []),
    ]

    /// Each row reads its comparison, shows it in an editor, reads it back, and writes text that parses to it.
    func testEachOperator() throws {
        for (text, title, value, options) in Self.rows {
            let parsed = try accepted(text)
            let row = try XCTUnwrap(try? PredicateBuilderRow(parsed), text)
            XCTAssertEqual(row.op.title, title, text)
            XCTAssertEqual(row.value, value, text)
            XCTAssertEqual(row.options, options, text)
            XCTAssertEqual(row.predicate, parsed, text)
            let shown = try builderRoundTrip(text, collections: ["launch_folders"])
            XCTAssertEqual(shown.shown, parsed, text)
            XCTAssertEqual(shown.editor.numberOfRows, 1, text)
            let written = PredicateBuilder.text(of: shown.shown)
            XCTAssertEqual(try indicatorPredicate(written), parsed, "\(text) wrote \(written)")
        }
    }

    /// Every operator in the table is one some row above shows.
    func testEveryOperatorIsPinned() {
        let pinned = Set(Self.rows.map(\.title))
        XCTAssertEqual(Set(PredicateBuilderRow.operators.map(\.title)), pinned)
    }

    /// The row's controls show the key, the operator with its options, and the value in the control its operator
    /// takes. A collection the Mac hasn't got stays offered, so the row shows it.
    func testRowViewShowsTheRow() throws {
        let cases: [(text: String, title: String, value: String, control: AnyClass?)] = [
            (#"process.signing_id BEGINSWITH[cd] "com.apple.""#, "begins with [cd]", "com.apple.", NSTextField.self),
            ("event.exec.target.is_adhoc_signed == NO", "is", "NO", NSPopUpButton.self),
            (#"process.executable.path IN {"/bin/sh", ""}"#, "is in", "/bin/sh,\"\"", NSTokenField.self),
            ("process.executable.path IN $gone", "is in collection", "$gone", NSPopUpButton.self),
            ("process.signing_id == nil", "is nil", "", nil),
        ]
        for (text, title, value, control) in cases {
            let view = try XCTUnwrap(PredicateBuilder.rowViews(in: try builderRoundTrip(text).editor).first, text)
            XCTAssertEqual(view.keyField.stringValue, view.row.key, text)
            XCTAssertEqual(view.keyField.toolTip, view.row.key, text)
            XCTAssertEqual(view.operatorMenu.titleOfSelectedItem, title, text)
            let shown = view.subviews.filter { !$0.isHidden && $0 !== view.keyField && $0 !== view.operatorMenu }
            XCTAssertEqual(shown.count, control == nil ? 0 : 1, text)
            if let control {
                let valueView = try XCTUnwrap(shown.first as? NSControl, text)
                XCTAssertTrue(valueView.isKind(of: control), text)
                let shownValue = (valueView as? NSPopUpButton)?.titleOfSelectedItem
                    ?? (valueView as? NSTokenField).map { _ in self.tokens(in: view) } ?? valueView.stringValue
                XCTAssertEqual(shownValue, value, text)
            }
        }
    }

    /// The operator menu offers the row's kind's operators in groups, then `[c]` and `[d]` for text, checked as the
    /// row has them. The picked operator's title shows its options.
    func testOperatorMenu() throws {
        let view = try XCTUnwrap(PredicateBuilder.rowViews(in: try builderRoundTrip(
            #"process.signing_id CONTAINS[c] "apple""#, collections: ["programs"]).editor).first)
        let items = try XCTUnwrap(view.operatorMenu.menu?.items)
        let titles = items.map { $0.isSeparatorItem ? "-" : $0.title }
        XCTAssertEqual(titles, ["is", "is not", "-", "contains [c]", "does not contain", "begins with",
                                "does not begin with", "ends with", "does not end with", "-", "is like", "is not like",
                                "matches", "does not match", "-", "is in", "is not in", "is in collection",
                                "is not in collection", "-", "is nil", "is not nil", "-", "Ignore Case [c]",
                                "Ignore Accents [d]"])
        XCTAssertEqual(items.filter { $0.state == .on }.map(\.title), ["contains [c]", "Ignore Case [c]"])
        let number = try XCTUnwrap(PredicateBuilder.rowViews(in: try builderRoundTrip("process.process_age_ms > 5")
            .editor).first)
        /// A Mac with no collections isn't offered them, and numbers take no options.
        XCTAssertEqual(number.operatorMenu.menu?.items.filter { !$0.isSeparatorItem }.map(\.title),
                       ["is", "is not", "is less than", "is at most", "is greater than", "is at least", "is in",
                        "is not in", "is nil", "is not nil"])
    }

    /// A collection's row takes no `[c]` or `[d]`, which `IN $name` refuses, and a number's row isn't offered
    /// collections, whose text entries never equal a number. Text with `IN[c] $name` stays in Text.
    func testCollectionsAreOfferedOnTextAloneWithoutOptions() throws {
        let view = try XCTUnwrap(PredicateBuilder.rowViews(in: try builderRoundTrip(
            "process.executable.path IN $programs", collections: ["programs"]).editor).first)
        let titles = view.operatorMenu.menu?.items.filter { !$0.isSeparatorItem }.map(\.title) ?? []
        XCTAssertFalse(titles.contains("Ignore Case [c]"))
        var row = try PredicateBuilderRow(NSPredicate(format: "process.executable.path IN $programs"))
        row.options = [.caseInsensitive]
        XCTAssertEqual(row.predicate.predicateFormat, "process.executable.path IN $programs")
        XCTAssertThrowsError(try PredicateBuilderRow(NSPredicate(format: "process.executable.path IN[c] $programs")))
        let number = try XCTUnwrap(PredicateBuilder.rowViews(in: try builderRoundTrip("process.process_age_ms > 5",
                                                                                      collections: ["programs"])
            .editor).first)
        let numberTitles = number.operatorMenu.menu?.items.map(\.title) ?? []
        XCTAssertFalse(numberTitles.contains("is in collection"))
        XCTAssertThrowsError(try PredicateBuilderRow(NSPredicate(format: "process.pid IN $programs")))
    }

    /// - Parameter view: A row view showing a set.
    /// - Returns: The set's tokens as they're shown, joined with commas.
    private func tokens(in view: PredicateBuilderRowView) -> String {
        let members = view.setField.objectValue as? [String] ?? []
        return members.map { $0.isEmpty ? PredicateBuilderRowView.emptyMember : $0 }.joined(separator: ",")
    }
}
