//
//  PredicateEditorModeTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Builder and Text
/// Pins how a predicate field picks the builder or the text, and keeps the two in step: it opens in the builder when
/// the builder shows the predicate, switching back and forth leaves the text alone, the builder reads a text it
/// didn't write, and an edit that puts the predicate back puts its bytes back.
final class PredicateEditorModeTests: XCTestCase {
    /// Written as no editor writes it: extra spaces, single quotes, and a boolean key alone.
    private static let loaded = #"process.signing_id  BEGINSWITH[c]   'com.apple.' AND process.is_platform_binary"#

    /// A predicate the builder shows opens in it, and one it doesn't opens in the text.
    func testOpening() {
        let shown = PredicateEditorMode(text: Self.loaded)
        XCTAssertEqual(shown.mode, .builder)
        XCTAssertNil(shown.refusal)
        XCTAssertEqual(shown.generation, 1)
        XCTAssertNotNil(shown.loaded)
        let refused = PredicateEditorMode(text: "event.exec.args.@count > 2")
        XCTAssertEqual(refused.mode, .text)
        XCTAssertEqual(refused.refusal?.description, "The builder can't show @count.")
        XCTAssertNil(refused.loaded)
    }

    /// Switching to the text and back changes no text, and the builder loads the predicate again.
    func testSwitchingKeepsTheText() throws {
        var mode = PredicateEditorMode(text: Self.loaded)
        let loaded = try XCTUnwrap(mode.loaded)
        mode.select(.text, text: Self.loaded)
        XCTAssertEqual(mode.mode, .text)
        XCTAssertNil(mode.refusal)
        mode.select(.builder, text: Self.loaded)
        XCTAssertEqual(mode.mode, .builder)
        XCTAssertEqual(mode.generation, 2)
        XCTAssertEqual(mode.loaded, loaded)
        XCTAssertNil(mode.edited(loaded))
    }

    /// An edit writes the editor's text, and an edit back to the loaded predicate writes the loaded bytes. The
    /// text the builder wrote isn't read again.
    func testEditsWriteText() throws {
        var mode = PredicateEditorMode(text: Self.loaded)
        let loaded = try XCTUnwrap(mode.loaded)
        let edited = try indicatorPredicate(#"process.signing_id BEGINSWITH[c] "com.apple." AND NOT "#
                                            + "process.is_platform_binary")
        let written = try XCTUnwrap(mode.edited(edited))
        XCTAssertEqual(written, #"process.signing_id BEGINSWITH[c] "com.apple." AND NOT "#
                       + "process.is_platform_binary == YES")
        XCTAssertEqual(try indicatorPredicate(written), edited)
        XCTAssertNil(mode.edited(edited))
        mode.textChanged(written)
        XCTAssertEqual(mode.generation, 1)
        XCTAssertEqual(mode.edited(loaded), Self.loaded)
    }

    /// A blank row added in the builder changes no text until its key is filled in.
    func testBlankRowsWriteNothing() throws {
        var mode = PredicateEditorMode(text: Self.loaded)
        let loaded = try XCTUnwrap(mode.loaded)
        let blank = PredicateBuilderRow.blank.predicate
        XCTAssertNil(mode.edited(NSCompoundPredicate(andPredicateWithSubpredicates: [loaded, blank])))
        var new = PredicateEditorMode(text: "")
        XCTAssertNil(new.edited(NSCompoundPredicate(andPredicateWithSubpredicates: [blank])))
        XCTAssertNil(new.edited(blank))
    }

    /// The text changed from outside the builder, as typed or as a representative event wrote it: the builder loads
    /// it, or gives way to the text with the reason.
    func testTextChangedElsewhere() {
        var mode = PredicateEditorMode(text: Self.loaded)
        mode.textChanged(#"process.signing_id == "com.apple.ls""#)
        XCTAssertEqual(mode.mode, .builder)
        XCTAssertEqual(mode.generation, 2)
        mode.textChanged("ANY process.signing_id == '-c'")
        XCTAssertEqual(mode.mode, .text)
        XCTAssertEqual(mode.refusal?.description, "The builder can't show ANY.")
        mode.textChanged(#"event.exec.args CONTAINS "-c""#)
        XCTAssertEqual(mode.mode, .text)
        XCTAssertNil(mode.refusal)
        mode.select(.builder, text: #"event.exec.args CONTAINS "-c""#)
        XCTAssertEqual(mode.mode, .builder)
        XCTAssertEqual(mode.generation, 3)
    }

    /// Typed in the text, then switched to the builder, the text is read as it is then.
    func testTypedThenSwitched() {
        var mode = PredicateEditorMode(text: "")
        mode.select(.text, text: "")
        for typed in ["p", "process.signing_id ==", #"process.signing_id == "a"#, #"process.signing_id == "a""#] {
            mode.textChanged(typed)
        }
        XCTAssertNil(mode.refusal)
        mode.select(.builder, text: #"process.signing_id == "a""#)
        XCTAssertEqual(mode.mode, .builder)
        XCTAssertEqual(mode.loaded, NSPredicate(format: #"process.signing_id == "a""#))
    }

    /// An editor that couldn't show the predicate exactly gives way to the text.
    func testFailed() {
        var mode = PredicateEditorMode(text: Self.loaded)
        mode.failed()
        XCTAssertEqual(mode.mode, .text)
        XCTAssertEqual(mode.refusal?.description, "The builder can't show this predicate exactly.")
    }
}
