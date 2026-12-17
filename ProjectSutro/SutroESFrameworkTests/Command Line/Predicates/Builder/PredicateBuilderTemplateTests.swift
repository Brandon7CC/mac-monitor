//
//  PredicateBuilderTemplateTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
import AppKit
@testable import SutroESFramework


// MARK: - Groups, text and layout
/// Pins the builder's groups as `NSPredicateEditor` shows them: All, Any and None, nested, with `NOT` of a row's
/// operator a row and any other `NOT` a None group. Then the text the builder writes, every key path the key chooser
/// lists surviving it, and rows that stay readable in a field the indicator editor's width, deep in groups.
@MainActor
final class PredicateBuilderTemplateTests: XCTestCase {
    /// The field's width in the 560 point indicator editor, less the form's insets and a scroller.
    private static let fieldWidth: CGFloat = 485

    /// Each predicate's rows, `C` for a group and `S` for a row, in order.
    private static let groups: [(text: String, rows: String)] = [
        (#"process.signing_id == "a""#, "S"),
        (#"NOT process.signing_id CONTAINS "a""#, "S"),
        (#"NOT process.signing_id == "a""#, "CS"),
        (#"process.signing_id == "a" AND process.signing_id != nil"#, "CSS"),
        (#"process.signing_id == "a" OR process.signing_id == "b" OR process.signing_id == nil"#, "CSSS"),
        (#"NOT (process.signing_id == "a" OR process.signing_id == "b")"#, "CSS"),
        (#"NOT (process.signing_id == "a" AND process.signing_id == "b")"#, "CCSS"),
        (#"process.signing_id == "a" AND (process.process_age_ms < 5 OR NOT (process.is_platform_binary == YES "#
         + #"AND NOT process.executable.path ENDSWITH[cd] "/sh")) AND process.executable.path IN {"/a", "/b"}"#,
         "CSCSCCSSS"),
    ]

    /// Each group shows as the stock compound row does, nested, and reads back as the same predicate.
    func testGroups() throws {
        for (text, rows) in Self.groups {
            let shown = try builderRoundTrip(text)
            XCTAssertEqual(shown.shown, shown.parsed, text)
            let editor = shown.editor
            let types = (0..<editor.numberOfRows).map { editor.rowType(forRow: $0) == .compound ? "C" : "S" }
            XCTAssertEqual(types.joined(), rows, text)
        }
    }

    /// A group's handle comes first, and its popup offers All, Any and None, as the stock compound template does.
    func testCompoundTemplate() throws {
        let template = try XCTUnwrap(PredicateBuilder.templates(collections: []).first as? CompoundRowTemplate)
        XCTAssertTrue(template.templateViews.first is PredicateRowHandle)
        let popup = try XCTUnwrap(template.templateViews.dropFirst().first as? NSPopUpButton)
        XCTAssertEqual(popup.itemArray.count, 3)
        let not = try indicatorPredicate(#"NOT process.signing_id == "a""#)
        XCTAssertEqual(template.match(for: not), 0.5)
        XCTAssertEqual(template.match(for: try indicatorPredicate(#"process.signing_id == "a" OR TRUEPREDICATE"#)), 1)
        XCTAssertEqual(template.displayableSubpredicates(of: not)?.count, 1)
        let comparison = try indicatorPredicate(#"process.signing_id == "a""#)
        XCTAssertEqual(template.match(for: comparison), 0)
        let row = ComparisonRowTemplate(collections: [])
        XCTAssertEqual(row.match(for: try indicatorPredicate(#"NOT process.signing_id CONTAINS "a""#)), 1)
        XCTAssertEqual(row.match(for: not), 0)
        XCTAssertNil(row.displayableSubpredicates(of: comparison))
    }

    /// A new predicate is one blank row, which writes no text, and the editor can't remove it.
    func testNewPredicate() throws {
        let editor = builderEditor()
        XCTAssertTrue(PredicateBuilder.show(nil, in: editor))
        XCTAssertEqual(editor.numberOfRows, 1)
        let view = try XCTUnwrap(PredicateBuilder.rowViews(in: editor).first)
        XCTAssertEqual(view.row, .blank)
        XCTAssertEqual(view.keyField.placeholderString, "Key path")
        XCTAssertFalse(editor.canRemoveAllRows)
        editor.reloadPredicate()
        XCTAssertEqual(PredicateBuilder.text(of: editor.objectValue as? NSPredicate), "")
    }

    /// An editor without the builder's templates can't show a predicate, and says so without raising.
    func testShowRefusesWithoutTemplates() throws {
        let editor = NSPredicateEditor()
        editor.rowTemplates = []
        XCTAssertFalse(PredicateBuilder.show(try indicatorPredicate(#"NOT process.signing_id == "a""#), in: editor))
    }

    /// The text written for each kind of row and group, which parses back to the same predicate.
    func testWriter() throws {
        let cases: [(row: String, written: String)] = [
            (#"event.exec.target.is_adhoc_signed"#, "event.exec.target.is_adhoc_signed == YES"),
            ("event.exec.target.is_adhoc_signed == 0", "event.exec.target.is_adhoc_signed == NO"),
            ("process.process_age_ms == 1", "process.process_age_ms == 1"),
            (#"process.signing_id == 'a "quoted" \\ path'"#, #"process.signing_id == "a \"quoted\" \\ path""#),
            (#"process.signing_id ==[cd] "Ä""#, #"process.signing_id ==[cd] "Ä""#),
            (#"process.signing_id == "a\nb\r\tc\u0001d\u007f" AND process.pid == 1"#,
             #"process.signing_id == "a\nb\r\tc\u0001d\u007f" AND process.pid == 1"#),
            ("process.pid == 18446744073709551615", "process.pid == 18446744073709551615"),
            ("process.pid == -9223372036854775808", "process.pid == -9223372036854775808"),
            (#"process.executable.path IN {"/a", ""}"#, #"process.executable.path IN {"/a", ""}"#),
            ("process.executable.path IN $launch_folders", "process.executable.path IN $launch_folders"),
            (#"NOT (process.signing_id == "a" OR process.signing_id == nil) AND NOT process.signing_id CONTAINS "b""#,
             #"NOT (process.signing_id == "a" OR process.signing_id == nil) AND NOT process.signing_id CONTAINS "b""#),
            (#"process.signing_id == "a" OR (process.signing_id == "b" AND process.signing_id == "c")"#,
             #"process.signing_id == "a" OR (process.signing_id == "b" AND process.signing_id == "c")"#),
        ]
        for (text, written) in cases {
            let shown = try builderRoundTrip(text).shown
            XCTAssertEqual(PredicateBuilder.text(of: shown), written, text)
            XCTAssertEqual(try indicatorPredicate(written), shown, text)
        }
        let blank = PredicateBuilderRow.blank.predicate
        let pruned = NSCompoundPredicate(andPredicateWithSubpredicates: [
            try indicatorPredicate(#"process.signing_id == "a""#),
            NSCompoundPredicate(orPredicateWithSubpredicates: [blank, blank]), blank,
        ])
        XCTAssertEqual(PredicateBuilder.text(of: pruned), #"process.signing_id == "a""#)
        /// An All group inside another, as the builder can make it, keeps its parentheses, though parsing joins them.
        let a = try indicatorPredicate(#"process.signing_id == "a""#)
        let notA = NSCompoundPredicate(notPredicateWithSubpredicate: a)
        let not = NSCompoundPredicate(notPredicateWithSubpredicate: notA)
        let nested = NSCompoundPredicate(andPredicateWithSubpredicates: [
            NSCompoundPredicate(andPredicateWithSubpredicates: [a, a]), not,
        ])
        XCTAssertEqual(PredicateBuilder.text(of: nested), #"(process.signing_id == "a" AND process.signing_id == "a") "#
                       + #"AND NOT (NOT process.signing_id == "a")"#)
    }

    /// Every key path the key chooser lists, written in a row, parses back to the same key path, reserved words
    /// such as `size` included.
    func testEveryKeyPathSurvivesTheText() throws {
        XCTAssertTrue(KeyPathChoices.all.contains("event.mprotect.size"))
        let isNil = try XCTUnwrap(PredicateBuilderRow.operators.first { $0.shape == .none })
        for key in KeyPathChoices.all {
            let row = PredicateBuilderRow(key: key, kind: .string, op: isNil, options: [], value: .none)
            let written = PredicateBuilder.text(of: row.predicate)
            XCTAssertEqual(try? PredicateBridge.predicate(withFormat: written), row.predicate, written)
        }
    }

    /// In a field the indicator editor's width, a row's controls fit before its buttons, the value keeps its least,
    /// and a long key path is cut in the middle. Rows deep in groups widen the editor, so each keeps a readable width.
    func testRowsStayReadable() throws {
        let longest = try XCTUnwrap(KeyPathChoices.all.max { $0.count < $1.count })
        let editor = try builderRoundTrip("\(longest) == 5 AND NOT (\(Self.groups.last!.text))").editor
        editor.setFrameSize(NSSize(width: Self.fieldWidth, height: editor.frame.height))
        let wide = ceil(PredicateBuilder.width(of: editor))
        XCTAssertGreaterThan(wide, Self.fieldWidth)
        editor.setFrameSize(NSSize(width: wide, height: editor.frame.height))
        editor.layoutSubtreeIfNeeded()
        for view in PredicateBuilder.rowViews(in: editor) {
            let room = try XCTUnwrap(view.room)
            XCTAssertGreaterThanOrEqual(room, PredicateBuilderRowView.readableWidth - 1, view.row.key)
            let shown = view.subviews.filter { !$0.isHidden }
            XCTAssertLessThanOrEqual(shown.map(\.frame.maxX).max() ?? 0, view.bounds.width + 0.5, view.row.key)
            XCTAssertGreaterThanOrEqual(view.keyField.frame.width, PredicateBuilderRowView.keyWidth, view.row.key)
            if let value = view.valueView as? NSTextField {
                XCTAssertGreaterThanOrEqual(value.frame.width, PredicateBuilderRowView.valueWidth, view.row.key)
            }
        }
        let top = try XCTUnwrap(PredicateBuilder.rowViews(in: editor).first)
        XCTAssertEqual(top.row.key, longest)
        XCTAssertEqual(top.keyField.cell?.lineBreakMode, .byTruncatingMiddle)
        XCTAssertEqual(top.keyField.toolTip, longest)
        /// Without the deep rows, the editor needs no more than the field.
        let shallow = try builderRoundTrip("\(longest) == 5").editor
        shallow.setFrameSize(NSSize(width: Self.fieldWidth, height: shallow.frame.height))
        XCTAssertLessThanOrEqual(PredicateBuilder.width(of: shallow), Self.fieldWidth)
    }

    /// A long key path doesn't squeeze a text value to its least: the value keeps its share of the row.
    func testATextValueKeepsItsShare() throws {
        let texts = KeyPathChoices.sections("", event: nil).flatMap(\.choices).filter { $0.kind == "text" }
        let longest = try XCTUnwrap(texts.map(\.path).filter { $0.hasPrefix("event.") }.max { $0.count < $1.count })
        let editor = try builderRoundTrip(#"\#(longest) CONTAINS[c] "/Library/LaunchAgents/""#).editor
        editor.setFrameSize(NSSize(width: Self.fieldWidth, height: editor.frame.height))
        editor.layoutSubtreeIfNeeded()
        let view = try XCTUnwrap(PredicateBuilder.rowViews(in: editor).first)
        let value = try XCTUnwrap(view.valueView as? NSTextField)
        let controls = view.bounds.width - PredicateBuilderRowView.leading
        XCTAssertGreaterThanOrEqual(value.frame.width, (controls * 0.4).rounded() - 1, "\(longest) in \(controls)")
    }
}
