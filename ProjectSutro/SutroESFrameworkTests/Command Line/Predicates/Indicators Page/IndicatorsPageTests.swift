//
//  IndicatorsPageTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Settings > Indicators' pages
/// Pins what Settings > Indicators' list does on each page: the search field searches the page shown, the rows of
/// indicators count only on their own page, the list picks a row while nothing is searched for, and the Collections
/// page stays when the rows change. Deleting an indicator asks first.
final class IndicatorsPageTests: XCTestCase {
    /// A persistence indicator that's on and an execution one that's off.
    private let indicators = [
        Indicator(name: "Launch agent", description: "", symbol: "star", color: .blue, predicate: "process.pid == 1",
                  tactic: .persistence),
        Indicator(name: "Ran a script", description: "", symbol: "star", color: .blue, predicate: "process.pid == 1",
                  isEnabled: false, tactic: .execution),
    ]

    /// It opens on every indicator. Only the indicators page has a row of indicators, and each page's search field
    /// says what it searches.
    func testPagesAndPrompts() {
        XCTAssertEqual(IndicatorsPage.start, .indicators(.all))
        XCTAssertEqual(IndicatorsPage.indicators(.off).scope, .off)
        XCTAssertNil(IndicatorsPage.collections.scope)
        XCTAssertEqual(IndicatorsPage.start.prompt, "Search indicators")
        XCTAssertEqual(IndicatorsPage.collections.prompt, "Search collections")
        XCTAssertEqual(IndicatorsPage.collectionsTitle, "Collections")
    }

    /// A search on the indicators page narrows the rows of indicators. On the Collections page it searches
    /// collections, so the rows of indicators stay as they are and count every indicator.
    func testSearchNarrowsIndicatorRowsOnlyOnTheirPage() {
        let searched = IndicatorScope.groups(for: indicators, search: "launch")
        XCTAssertEqual(IndicatorsPage.start.groups(for: indicators, search: "launch"), searched)
        XCTAssertEqual(IndicatorsPage.collections.groups(for: indicators, search: "launch"),
                       IndicatorScope.groups(for: indicators))
        XCTAssertNotEqual(searched, IndicatorScope.groups(for: indicators))
        XCTAssertEqual(IndicatorsPage.start.indicatorSearch("launch"), "launch")
        XCTAssertEqual(IndicatorsPage.collections.indicatorSearch("launch"), "")
    }

    /// The list picks the page's row while nothing is searched for, and none while a search runs on the indicators
    /// page. The Collections row stays picked while its page searches collections.
    func testListSelection() {
        let execution = IndicatorsPage.indicators(.tactic(.execution))
        XCTAssertEqual(execution.listSelection(search: ""), execution)
        XCTAssertEqual(execution.listSelection(search: "  "), execution)
        XCTAssertNil(execution.listSelection(search: "script"))
        XCTAssertNil(IndicatorsPage.start.listSelection(search: "launch"))
        XCTAssertEqual(IndicatorsPage.collections.listSelection(search: ""), .collections)
        XCTAssertEqual(IndicatorsPage.collections.listSelection(search: "launch"), .collections)
    }

    /// Deleting asks by name. Mac Monitor's own indicator comes back with Restore Defaults, and one someone added
    /// doesn't.
    func testDeleteQuestion() throws {
        let shipped = try XCTUnwrap(CompiledIndicators.shippedDefaults.values.first)
        let own = IndicatorsPage.deleteQuestion(for: indicators[0])
        XCTAssertEqual(own.title, "Delete Launch agent?")
        XCTAssertEqual(own.message, "It can't be brought back.")
        XCTAssertEqual(IndicatorsPage.deleteQuestion(for: shipped).title, "Delete \(shipped.name)?")
        XCTAssertEqual(IndicatorsPage.deleteQuestion(for: shipped).message, "Restore Defaults brings it back.")
    }

    /// When the rows of indicators change, a row that's gone shows every indicator, a row that's still there stays,
    /// and the Collections page stays whatever the rows are.
    func testKeepingAPageWhenRowsChange() {
        let rows = Array(IndicatorScope.groups(for: indicators).joined())
        XCTAssertEqual(IndicatorsPage.indicators(.tactic(.execution)).keeping(rows), .indicators(.tactic(.execution)))
        XCTAssertEqual(IndicatorsPage.indicators(.tactic(.impact)).keeping(rows), .start)
        XCTAssertEqual(IndicatorsPage.collections.keeping(rows), .collections)
        XCTAssertEqual(IndicatorsPage.collections.keeping([]), .collections)
    }
}
