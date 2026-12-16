//
//  IndicatorFactTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/11/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - One fact
/// Pins the clause each of a fact's comparisons writes, the text each suggests, when a ticked fact lacks a value, when
/// "is, for any user" is offered, and which collections are offered for a value.
final class IndicatorFactTests: XCTestCase {
    /// The tests' collections (``factCollections``), as the picker checks values against them.
    private var collections = IndicatorFactCollections(IndicatorCollections())

    override func setUpWithError() throws {
        collections = IndicatorFactCollections(try factCollections)
    }

    /// - Parameters:
    ///   - keyPath: The key path.
    ///   - value: The value.
    ///   - comparison: The comparison to pick, or `nil` for the first.
    /// - Returns: A ticked fact.
    private func fact(_ keyPath: String, _ value: IndicatorFact.Value,
                      _ comparison: IndicatorFact.Comparison? = nil) -> IndicatorFact {
        var fact = IndicatorFact(keyPath: keyPath, label: "", value: value,
                                 comparisons: IndicatorFact.comparisons(for: value, keyPath: keyPath,
                                                                        collections: collections),
                                 isTicked: true)
        if let comparison { fact.choose(comparison) }
        return fact
    }

    func testEachComparisonWritesItsClause() {
        let path = "target_path", file = IndicatorFact.Value.string("/Users/alice/Documents/report.txt")
        XCTAssertEqual(fact(path, file).clause, #"target_path == "/Users/alice/Documents/report.txt""#)
        XCTAssertEqual(fact(path, file, .isNot).clause, #"target_path != "/Users/alice/Documents/report.txt""#)
        XCTAssertEqual(fact(path, file, .beginsWith).clause, #"target_path BEGINSWITH "/Users/alice/Documents/""#)
        XCTAssertEqual(fact(path, file, .endsWith).clause, #"target_path ENDSWITH "/report.txt""#)
        var contains = fact(path, file, .contains)
        contains.text = "Documents"
        XCTAssertEqual(contains.clause, #"target_path CONTAINS "Documents""#)
        XCTAssertEqual(fact(path, file, .anyUserLike).clause, #"target_path LIKE "/Users/*/Documents/report.txt""#)
        let age = "event.exec.executable_age_ms"
        XCTAssertEqual(fact(age, .number("1500"), .lessThan).clause, "event.exec.executable_age_ms < 1500")
        XCTAssertEqual(fact(age, .number("1500"), .greaterThan).clause, "event.exec.executable_age_ms > 1500")
        XCTAssertEqual(fact("process.is_platform_binary", .boolean(true)).clause, "process.is_platform_binary == YES")
        XCTAssertEqual(fact("process.is_platform_binary", .boolean(false)).clause, "process.is_platform_binary == NO")
        XCTAssertEqual(fact("process.is_platform_binary", .boolean(true), .isNot).clause,
                       "process.is_platform_binary != YES")
        let name = "event.exec.target.executable.name"
        let held = IndicatorFact.Comparison.inCollection(name: "download_tool_names", title: "Download tool names")
        XCTAssertEqual(fact(name, .string("curl"), held).clause,
                       "event.exec.target.executable.name IN $download_tool_names")
    }

    func testReservedWordsAndQuotesAreEscaped() {
        XCTAssertEqual(fact("event.mprotect.size", .number("4096")).clause, "event.mprotect.#size == 4096")
        XCTAssertEqual(fact("event.exec.command_line", .string(#"say "hi" \ there"#)).clause,
                       #"event.exec.command_line == "say \"hi\" \\ there""#)
    }

    func testEmptyTextWritesNothingAndNeedsAValue() {
        var fact = fact("event.exec.command_line", .string("curl -sL https://example.com"), .contains)
        XCTAssertEqual(fact.text, "")
        XCTAssertNil(fact.clause)
        XCTAssertTrue(fact.needsValue)
        XCTAssertEqual(fact.valueProblem, "Type a value.")
        fact.isTicked = false
        XCTAssertFalse(fact.needsValue)
    }

    func testANumberNeedsANumber() {
        var age = fact("event.exec.executable_age_ms", .number("1500"))
        for text in ["abc", "nan", "inf", "15 00"] {
            age.text = text
            XCTAssertNil(age.clause, text)
            XCTAssertEqual(age.valueProblem, "Type a number.", text)
        }
        age.text = "2.5"
        XCTAssertEqual(age.clause, "event.exec.executable_age_ms == 2.5")
        XCTAssertNil(age.valueProblem)
    }

    func testIsInWritesTheCollectionWhateverTheText() {
        let held = IndicatorFact.Comparison.inCollection(name: "download_tool_names", title: "Download tool names")
        var picked = fact("event.exec.target.executable.name", .string("curl"), held)
        picked.text = ""
        XCTAssertEqual(picked.clause, "event.exec.target.executable.name IN $download_tool_names")
        XCTAssertFalse(picked.needsValue)
        picked.text = "wget"
        XCTAssertEqual(picked.clause, "event.exec.target.executable.name IN $download_tool_names")
    }

    func testBeginsWithSuggestsTheFolder() {
        let picked = fact("target_path", .string("/private/tmp/update"), .beginsWith)
        XCTAssertEqual(picked.text, "/private/tmp/")
        XCTAssertEqual(fact("process.signing_id", .string("com.apple.curl"), .beginsWith).text, "com.apple.curl")
    }

    func testAnyUserIsOfferedOnlyInAUsersHomeFolder() {
        let offers = { (path: String) in self.fact("target_path", .string(path)).comparisons.contains(.anyUserLike) }
        XCTAssertTrue(offers("/Users/alice/Documents/report.txt"))
        XCTAssertFalse(offers("/Users/Shared/report.txt"))
        XCTAssertFalse(offers("/Users/alice"))
        XCTAssertFalse(offers("/private/tmp/report.txt"))
        XCTAssertEqual(IndicatorFact.anyUserPattern("/Users/bob/a*b?.txt"), #"/Users/*/a\*b\?.txt"#)
    }

    func testCollectionsHoldingAValueAreOffered() {
        let held = collections.holding("curl", keyPath: "event.exec.target.executable.name")
        XCTAssertEqual(held.map(\.name), ["download_tool_names"])
        XCTAssertEqual(held.map(\.title), ["Download tool names"])
        XCTAssertEqual(collections.holding("curl", keyPath: "event.exec.target.executable.name").map(\.name),
                       ["download_tool_names"])
        let comparison = fact("event.exec.target.executable.name", .string("curl")).comparisons.last
        XCTAssertEqual(comparison?.title, "is in Download tool names")
        XCTAssertTrue(collections.holding("python3", keyPath: "process.executable.name").isEmpty)
    }

    func testOnlyCollectionsOfTheValuesKindAreChecked() {
        XCTAssertTrue(collections.holding("curl", keyPath: "event.exec.command_line").isEmpty)
        XCTAssertTrue(collections.holding("curl", keyPath: "event.new_flow.remote_hostname").isEmpty)
        let fits = { (holds: IndicatorCollection.Holds, keyPath: String) in
            IndicatorFactCollections.fits(holds, keyPath: keyPath)
        }
        XCTAssertTrue(fits(.paths, "target_path"))
        XCTAssertTrue(fits(.processes, "process.signing_id"))
        XCTAssertFalse(fits(.hosts, "target_path"))
        XCTAssertTrue(fits(.hosts, "event.new_flow.remote_hostname"))
        XCTAssertFalse(fits(.paths, "event.new_flow.remote_hostname"))
        XCTAssertTrue(fits(.commandLines, "event.exec.command_line"))
        XCTAssertTrue(fits(.commandLines, "launched_by.command_lines"))
        XCTAssertFalse(fits(.paths, "lineage.command_lines"))
        XCTAssertTrue(fits(.fileTypes, "event.close.file_type"))
        XCTAssertTrue(fits(.other, "event.close.file_type"))
    }
}
