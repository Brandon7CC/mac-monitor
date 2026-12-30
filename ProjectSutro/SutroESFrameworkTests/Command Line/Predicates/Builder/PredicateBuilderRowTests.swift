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
        (#"process.executable.path == "/bin/sh""#, "==", .text("/bin/sh"), []),
        (#"process.executable.path ==[c] "/bin/SH""#, "==", .text("/bin/SH"), [.caseInsensitive]),
        (#"process.executable.path != "/bin/sh""#, "!=", .text("/bin/sh"), []),
        (#"process.executable.path == """#, "==", .text(""), []),
        (#"process.executable.path CONTAINS[c] "tmp""#, "CONTAINS", .text("tmp"), [.caseInsensitive]),
        (#"NOT process.executable.path CONTAINS[cd] "tmp""#, "NOT CONTAINS", .text("tmp"),
         [.caseInsensitive, .diacriticInsensitive]),
        (#"process.signing_id BEGINSWITH[d] "com.apple.""#, "BEGINSWITH", .text("com.apple."),
         [.diacriticInsensitive]),
        (#"NOT process.signing_id BEGINSWITH "com.apple.""#, "NOT BEGINSWITH", .text("com.apple."), []),
        (#"process.executable.path ENDSWITH "/osascript""#, "ENDSWITH", .text("/osascript"), []),
        (#"NOT process.executable.path ENDSWITH "/osascript""#, "NOT ENDSWITH", .text("/osascript"), []),
        (#"process.executable.path LIKE "*/tmp/*""#, "LIKE", .text("*/tmp/*"), []),
        (#"NOT process.executable.path LIKE[c] "*/tmp/*""#, "NOT LIKE", .text("*/tmp/*"), [.caseInsensitive]),
        (#"process.executable.path MATCHES "^/tmp/.*$""#, "MATCHES", .text("^/tmp/.*$"), []),
        (#"NOT process.executable.path MATCHES "^/tmp/.*$""#, "NOT MATCHES", .text("^/tmp/.*$"), []),
        ("process.process_age_ms == 5", "==", .text("5"), []),
        ("process.process_age_ms != -5", "!=", .text("-5"), []),
        ("process.process_age_ms < 1000", "<", .text("1000"), []),
        ("process.process_age_ms <= 1.5", "<=", .text("1.5"), []),
        ("process.process_age_ms > 1000", ">", .text("1000"), []),
        ("process.process_age_ms >= 1000", ">=", .text("1000"), []),
        ("process.process_age_ms > 9007199254740993", ">", .text("9007199254740993"), []),
        ("process.process_age_ms > 0.5", ">", .text("0.5"), []),
        (#"process.executable.path IN {"/bin/sh", "", "/bin/zsh"}"#, "IN", .set(["/bin/sh", "", "/bin/zsh"]), []),
        (#"process.executable.path IN[c] {"/bin/sh"}"#, "IN", .set(["/bin/sh"]), [.caseInsensitive]),
        (#"NOT process.executable.path IN {"/bin/sh"}"#, "NOT IN", .set(["/bin/sh"]), []),
        ("process.process_age_ms IN {1, 2}", "IN", .set(["1", "2"]), []),
        ("process.executable.path IN $launch_folders", "IN $", .collection("launch_folders"), []),
        ("NOT process.executable.path IN $program_names", "NOT IN $", .collection("program_names"), []),
        ("process.signing_id == nil", "== nil", .none, []),
        ("process.signing_id != nil", "!= nil", .none, []),
        ("process.process_age_ms == nil", "== nil", .none, []),
        ("event.exec.target.is_adhoc_signed == YES", "==", .boolean(true), []),
        ("event.exec.target.is_adhoc_signed", "==", .boolean(true), []),
        ("event.exec.target.is_adhoc_signed == NO", "==", .boolean(false), []),
        ("event.exec.target.is_adhoc_signed != YES", "!=", .boolean(true), []),
        ("event.exec.target.is_adhoc_signed == 1", "==", .boolean(true), []),
        (#"event.exec.args CONTAINS "-c""#, "CONTAINS", .text("-c"), []),
        (#"lineage.parent.executable.path ENDSWITH "/sh""#, "ENDSWITH", .text("/sh"), []),
        ("someone.own_key == 5", "==", .text("5"), []),
        (#"someone.own_key == "five""#, "==", .text("five"), []),
        ("process.signing_id ==[cd] \"R\u{E9}sum\u{E9}\"", "==", .text("R\u{E9}sum\u{E9}"),
         [.caseInsensitive, .diacriticInsensitive]),
        ("process.signing_id == \"Re\u{301}sume\u{301}\"", "==", .text("Re\u{301}sume\u{301}"), []),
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
            (#"process.signing_id BEGINSWITH[cd] "com.apple.""#, "BEGINSWITH[cd]", "com.apple.", NSTextField.self),
            ("event.exec.target.is_adhoc_signed == NO", "==", "NO", NSPopUpButton.self),
            (#"process.executable.path IN {"/bin/sh", ""}"#, "IN", "/bin/sh,\"\"", NSTokenField.self),
            ("process.executable.path IN $gone", "IN $", "gone", NSPopUpButton.self),
            ("process.signing_id == nil", "== nil", "", nil),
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
    /// row has them, and Another Key last, in a section of its own, where the operator takes a key. The picked
    /// operator's title shows its options. `MATCHES` isn't offered, which the Security Extension refuses.
    func testOperatorMenu() throws {
        let view = try XCTUnwrap(PredicateBuilder.rowViews(in: try builderRoundTrip(
            #"process.signing_id CONTAINS[c] "apple""#, collections: ["programs"]).editor).first)
        let items = try XCTUnwrap(view.operatorMenu.menu?.items)
        let titles = items.map { $0.isSeparatorItem ? "-" : $0.title }
        XCTAssertEqual(titles, ["==", "!=", "-", "CONTAINS[c]", "NOT CONTAINS", "BEGINSWITH", "NOT BEGINSWITH",
                                "ENDSWITH", "NOT ENDSWITH", "-", "LIKE", "NOT LIKE", "-",
                                "IN", "NOT IN", "IN $", "NOT IN $", "-", "== nil", "!= nil", "-", "Ignore Case [c]",
                                "Ignore Accents [d]"])
        XCTAssertEqual(items.filter { $0.state == .on }.map(\.title), ["CONTAINS[c]", "Ignore Case [c]"])
        let number = try XCTUnwrap(PredicateBuilder.rowViews(in: try builderRoundTrip("process.process_age_ms > 5")
            .editor).first)
        /// A Mac with no collections isn't offered them, and numbers take no options.
        XCTAssertEqual(number.operatorMenu.menu?.items.filter { !$0.isSeparatorItem }.map(\.title),
                       ["==", "!=", "<", "<=", ">", ">=", "IN", "NOT IN", "== nil", "!= nil", "Another Key"])
        /// A key the record always has, and never null, is offered no check for `nil`.
        let always = try XCTUnwrap(PredicateBuilder.rowViews(in: try builderRoundTrip("process.pid > 5").editor).first)
        XCTAssertEqual(always.operatorMenu.menu?.items.filter { !$0.isSeparatorItem }.map(\.title),
                       ["==", "!=", "<", "<=", ">", ">=", "IN", "NOT IN", "Another Key"])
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
        XCTAssertFalse(numberTitles.contains("IN $"))
        XCTAssertThrowsError(try PredicateBuilderRow(NSPredicate(format: "process.pid IN $programs")))
    }

    /// - Parameter view: A row view showing a set.
    /// - Returns: The set's tokens as they're shown, joined with commas.
    private func tokens(in view: PredicateBuilderRowView) -> String {
        let members = view.setField.objectValue as? [String] ?? []
        return members.map { $0.isEmpty ? PredicateBuilderRowView.emptyMember : $0 }.joined(separator: ",")
    }
}
