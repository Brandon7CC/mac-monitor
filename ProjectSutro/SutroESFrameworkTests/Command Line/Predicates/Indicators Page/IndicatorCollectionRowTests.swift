//
//  IndicatorCollectionRowTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - The Collections page's rows
/// Pins what the Collections page lists: each collection in name order with what it holds, its entries and how many
/// indicators use it, what a search finds, the unreadable collections by name, the Collections row's count, and what
/// the page says when it lists nothing. Also that every Holds and entry kind has its own title.
final class IndicatorCollectionRowTests: XCTestCase {
    /// The launch folders, which one indicator uses, and the program names, which none does.
    private func set() throws -> IndicatorSet {
        IndicatorSet([collectionUser("Launch"), ownIndicator("Plain", "process.pid == 1")],
                     collections: try IndicatorCollections([programNames(), launchFolders()]))
    }

    /// The rows come in name order, each saying what it holds, how many entries, and how many indicators use it.
    func testRowsInNameOrderWithTheirCounts() throws {
        let rows = IndicatorCollectionRow.rows(of: try set())
        XCTAssertEqual(rows.map(\.id), ["launch_folders", "programs"])
        XCTAssertEqual(rows.map(\.summary), ["Paths, 2 entries", "Processes, 2 entries"])
        XCTAssertEqual(rows.map(\.usage), ["Used by 1", "Unused"])
        let one = IndicatorCollectionRow(collection: programNames(["curl"]), useCount: 2)
        XCTAssertEqual(one.summary, "Processes, 1 entry")
        XCTAssertEqual(one.usage, "Used by 2")
    }

    /// A search finds a collection by its name, with or without `$`, its description, what it holds, or an entry's
    /// value, ignoring case. Every word must be found. Spaces alone find every one.
    func testSearchFindsCollections() throws {
        let set = try set()
        let found = { (search: String) in IndicatorCollectionRow.rows(of: set, search: search).map(\.id) }
        XCTAssertEqual(found("$PROG"), ["programs"])
        XCTAssertEqual(found("launchd"), ["launch_folders"])
        XCTAssertEqual(found("processes"), ["programs"])
        XCTAssertEqual(found("wget"), ["programs"])
        XCTAssertEqual(found("LaunchAgents paths"), ["launch_folders"])
        XCTAssertEqual(found("LaunchAgents wget"), [])
        XCTAssertEqual(found("  "), ["launch_folders", "programs"])
    }

    /// Unreadable collections are listed by name, once each in name order, and a search finds them by name.
    func testUnreadableNames() {
        XCTAssertEqual(IndicatorCollectionRow.unreadable(["zeta", "alpha", "zeta"]), ["alpha", "zeta"])
        XCTAssertEqual(IndicatorCollectionRow.unreadable(["zeta", "alpha"], search: "$alp"), ["alpha"])
    }

    /// The Collections row counts every collection, the unreadable included once each, and on its page while
    /// searching, those the search finds. The page's top line says how many are in use, out of every collection, the
    /// unreadable included, none of which is in use.
    func testCountAndSummary() throws {
        let set = try set()
        XCTAssertEqual(IndicatorCollectionRow.count(of: set, unreadable: ["newer", "newer"]), "3")
        XCTAssertEqual(IndicatorCollectionRow.count(of: set, unreadable: ["newer"], search: "  "), "3")
        XCTAssertEqual(IndicatorCollectionRow.count(of: set, unreadable: ["newer"], search: "curl"), "1")
        XCTAssertEqual(IndicatorCollectionRow.count(of: set, unreadable: ["newer"], search: "$new"), "1")
        XCTAssertEqual(IndicatorCollectionRow.summary(of: set), "1 of 2 collections in use")
        XCTAssertEqual(IndicatorCollectionRow.summary(of: set, unreadable: ["newer"]), "1 of 3 collections in use")
        XCTAssertEqual(IndicatorCollectionRow.summary(of: IndicatorSet()), "No collections")
        XCTAssertEqual(IndicatorCollectionRow.summary(of: IndicatorSet(), unreadable: ["newer"]),
                       "0 of 1 collection in use")
        let single = IndicatorSet([], collections: try IndicatorCollections([programNames()]))
        XCTAssertEqual(IndicatorCollectionRow.summary(of: single), "0 of 1 collection in use")
    }

    /// The collections the indicators pack carries are listed on the page, so the Collections row counts them with
    /// the Mac's own, and a search counts those it finds. The page's top line says how many the pack carries, after
    /// the Mac's own when it has some.
    func testThePacksCollectionsAreCountedAndSummarized() throws {
        let pack = try IndicatorCollections([launchFolders("pack_folders")])
        var set = try set()
        set.builtIn = pack
        XCTAssertEqual(IndicatorCollectionRow.count(of: set, unreadable: ["newer"]), "4")
        XCTAssertEqual(IndicatorCollectionRow.count(of: set, unreadable: [], search: "folders"), "2")
        XCTAssertEqual(IndicatorCollectionRow.count(of: set, unreadable: [], search: "$pack"), "1")
        XCTAssertEqual(IndicatorCollectionRow.pageSummary(of: set),
                       "1 of 2 collections in use, 1 from the indicators pack")
        let packOnly = IndicatorSet([], collections: IndicatorCollections(), builtIn: pack)
        XCTAssertEqual(IndicatorCollectionRow.count(of: packOnly, unreadable: []), "1")
        XCTAssertEqual(IndicatorCollectionRow.pageSummary(of: packOnly), "1 from the indicators pack")
        XCTAssertEqual(IndicatorCollectionRow.pageSummary(of: packOnly, unreadable: ["newer"]),
                       "0 of 1 collection in use, 1 from the indicators pack")
        XCTAssertEqual(IndicatorCollectionRow.pageSummary(of: try self.set()), "1 of 2 collections in use")
        XCTAssertEqual(IndicatorCollectionRow.pageSummary(of: IndicatorSet()), "No collections")
    }

    /// Use counts counted once by the caller are used as given, in each row and in the top line.
    func testGivenUseCounts() throws {
        let set = try set()
        let counts = ["launch_folders": 0, "programs": 3]
        XCTAssertEqual(IndicatorCollectionRow.rows(of: set, useCounts: counts).map(\.usage), ["Unused", "Used by 3"])
        XCTAssertEqual(IndicatorCollectionRow.rows(of: set, useCounts: set.useCounts),
                       IndicatorCollectionRow.rows(of: set))
        XCTAssertEqual(IndicatorCollectionRow.summary(of: set, useCounts: counts), "1 of 2 collections in use")
        XCTAssertEqual(IndicatorCollectionRow.summary(of: set, useCounts: [:]), "0 of 2 collections in use")
    }

    /// With none, the page says what a collection is in one line. A search that finds none says so. With rows, or
    /// only unreadable ones, it says nothing.
    func testEmptyText() throws {
        XCTAssertEqual(IndicatorCollectionRow.emptyText([], unreadable: [], search: ""),
                       "A collection is a named set of values that an indicator's predicate tests with key_path IN "
                       + "$name.")
        XCTAssertEqual(IndicatorCollectionRow.emptyText([], unreadable: [], search: "x"), "No collections match.")
        XCTAssertNil(IndicatorCollectionRow.emptyText([], unreadable: ["newer"], search: ""))
        XCTAssertNil(IndicatorCollectionRow.emptyText(IndicatorCollectionRow.rows(of: try set()), unreadable: [],
                                                      search: ""))
    }

    /// Every Holds and every entry kind has a title of its own, and each kind's help gives an example.
    func testTitles() {
        let holds = IndicatorCollection.Holds.allCases.map(\.title)
        XCTAssertEqual(holds, ["Paths", "Processes", "File types", "Command lines", "Hosts", "Other"])
        let kinds = IndicatorCollection.Entry.Kind.allCases
        XCTAssertEqual(kinds.map(\.title), ["Is", "Is in folder", "Starts with", "Ends with", "Contains", "Is like",
                                            "Is in a home folder at", "Is in a home folder's",
                                            "Starts in a home folder at"])
        XCTAssertEqual(Set(kinds.map(\.help)).count, kinds.count)
        for kind in kinds { XCTAssertTrue(kind.help.contains("such as "), kind.rawValue) }
    }
}
