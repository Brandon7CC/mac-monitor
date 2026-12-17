//
//  IndicatorEngineBuiltInCollectionTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/16/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - The pack's collections in Mac Monitor
/// Pins how Mac Monitor holds the collections its indicators pack carries: published and cached beside the Mac's own,
/// never mixed with them, and listed on the Collections page apart, a conflicting one marked.
final class IndicatorEngineBuiltInCollectionTests: XCTestCase {
    /// An engine on a set whose pack carries `launch_folders`, after its first list.
    ///
    /// - Parameter defaults: Where it caches.
    /// - Returns: The engine and the pack.
    private func listedEngine(_ defaults: UserDefaults) throws -> (engine: IndicatorEngine, pack: IndicatorPack) {
        let pack = try IndicatorPackCollectionTests.pack()
        let set = SavedIndicatorSet(directory: try makeIndicatorDirectory(), owner: getuid(),
                                    linked: IndicatorBaseline(installed: pack, source: .linked))
        set.load()
        let engine = IndicatorEngine(defaults: defaults, transport: transport(to: set))
        XCTAssertEqual(send(IndicatorRequest(.list), through: engine)?.status, .ok)
        return (engine, pack)
    }

    /// The engine publishes the pack's collections apart from the Mac's own, keeps them with the set, and a new
    /// engine starts from them.
    func testThePacksCollectionsArePublishedAndKept() throws {
        let defaults = makeDefaults()
        let (engine, _) = try listedEngine(defaults)
        XCTAssertEqual(engine.builtInCollections.names, ["launch_folders"])
        XCTAssertTrue(engine.collections.isEmpty)
        XCTAssertEqual(engine.indicatorSet.available.names, ["launch_folders"])
        XCTAssertTrue(IndicatorEngine.cachedSet(in: defaults).isIdentical(to: engine.indicatorSet))
        XCTAssertEqual(IndicatorEngine(defaults: defaults).builtInCollections.names, ["launch_folders"])
        XCTAssertTrue(IndicatorEngine.cachedSet(in: makeDefaults()).builtIn.isIdentical(
            to: LinkedIndicatorPack.pack.collections), "None kept yet")
    }

    /// The page lists the pack's collections in their own rows, with how many indicators use each. One a Mac's own
    /// has the name of says it's conflicting and is used by none.
    func testThePageListsThePacksCollectionsApart() throws {
        let (engine, _) = try listedEngine(makeDefaults())
        XCTAssertEqual(IndicatorCollectionRow.rows(of: engine.indicatorSet), [])
        let rows = IndicatorCollectionRow.builtInRows(of: engine.indicatorSet)
        XCTAssertEqual(rows.map(\.id), ["launch_folders"])
        XCTAssertEqual(rows.map(\.usage), ["Used by 1"])
        XCTAssertEqual(rows.map(\.isBuiltIn), [true])
        XCTAssertEqual(rows.map(\.isConflicting), [false])
        XCTAssertEqual(IndicatorCollectionRow.builtInRows(of: engine.indicatorSet, search: "nothing like it"), [])
        XCTAssertNil(IndicatorCollectionRow.emptyText([], unreadable: [], search: "", builtIn: rows))

        let mine = launchFolders(entries: [.init(.subpath, "/tmp")])
        XCTAssertEqual(send(IndicatorRequest(.setCollections, collections: [mine]), through: engine)?.status, .ok)
        let conflicting = IndicatorCollectionRow.builtInRows(of: engine.indicatorSet)
        XCTAssertEqual(conflicting.map(\.usage), ["Conflicting"])
        XCTAssertEqual(conflicting.map(\.isConflicting), [true])
        XCTAssertEqual(IndicatorCollectionRow.rows(of: engine.indicatorSet).map(\.id), ["launch_folders"])
        XCTAssertEqual(engine.indicatorSet.available["launch_folders"], mine)
    }

    /// The counts on the built in rows are the ones a caller gives, counted once, and the rows count for themselves
    /// when none is given. A conflicting collection is counted by the indicators that name it all the same.
    func testTheRowsUseTheCountsTheCallerGives() throws {
        let (engine, _) = try listedEngine(makeDefaults())
        let set = engine.indicatorSet
        XCTAssertEqual(set.builtInUseCounts, ["launch_folders": 1])
        XCTAssertEqual(IndicatorCollectionRow.builtInRows(of: set, useCounts: ["launch_folders": 7]).map(\.usage),
                       ["Used by 7"])
        XCTAssertEqual(IndicatorCollectionRow.builtInRows(of: set, useCounts: [:]).map(\.usage), ["Unused"])
        XCTAssertEqual(IndicatorCollectionRow.builtInRows(of: set).map(\.usage), ["Used by 1"])
        XCTAssertEqual(set.useCounts, [:], "The Mac's own counts leave the pack's out")
    }
}
