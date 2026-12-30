//
//  IndicatorEngineCollectionTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - The collections Mac Monitor shows and keeps
/// Pins how Mac Monitor's side of the Mac's set takes the collections: published with the indicators, from every
/// reply, and kept with them, written together, so a search, an export or Open Trace never pairs one set's indicators
/// with another's collections. The indicators stay the array 3.3 and earlier cached, which reads with no
/// collections.
final class IndicatorEngineCollectionTests: XCTestCase {
    /// A change to the collections alone is published and kept, though the indicators are as they were, a view
    /// watching the engine is told, and a new engine starts from it.
    func testTheCollectionsArePublishedAndKeptWithTheIndicators() throws {
        let defaults = makeDefaults()
        let set = try makeSavedIndicatorSet()
        set.load()
        let engine = IndicatorEngine(defaults: defaults, transport: transport(to: set))
        XCTAssertTrue(engine.collections.isEmpty)
        XCTAssertEqual(send(IndicatorRequest(.list), through: engine)?.status, .ok)
        let indicators = engine.indicators
        var told = 0
        let watching = engine.objectWillChange.sink { _ in told += 1 }
        defer { watching.cancel() }

        let folders = launchFolders()
        XCTAssertEqual(send(IndicatorRequest(.setCollections, collections: [folders]), through: engine)?.status, .ok)
        XCTAssertGreaterThan(told, 0)
        XCTAssertEqual(engine.indicators, indicators)
        XCTAssertEqual(engine.collections["launch_folders"], folders)
        XCTAssertEqual(engine.indicatorSet,
                       IndicatorSet(indicators, collections: engine.collections, builtIn: .shipped))
        XCTAssertTrue(IndicatorEngine.cachedSet(in: defaults).isIdentical(to: engine.indicatorSet))
        XCTAssertEqual(IndicatorEngine(defaults: defaults).collections, engine.collections)
    }

    /// The array of indicators Mac Monitor 3.3 and earlier cached reads with no collections. An indicator or a
    /// collection that doesn't read is left out of it, and of Mac Monitor's own as last sent, rather than losing the
    /// rest, and so is a second collection with a name already read.
    func testTheCacheReadsLeniently() throws {
        let defaults = makeDefaults()
        let mine = ownIndicator("Mine", CompiledIndicatorsTests.everyExec)
        defaults.set(try JSONEncoder().encode(Indicator.listedDefaults + [mine]), forKey: IndicatorEngine.cacheKey)
        let legacy = IndicatorEngine.cachedSet(in: defaults)
        XCTAssertEqual(legacy.indicators, Indicator.listedDefaults + [mine])
        XCTAssertTrue(legacy.collections.isEmpty)

        let unreadable = try JSONSerialization.data(withJSONObject: [["name": 7]]
            + XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode([mine])) as? [Any]))
        defaults.set(unreadable, forKey: IndicatorEngine.cacheKey)
        XCTAssertEqual(IndicatorEngine.cachedSet(in: defaults).indicators, [mine])
        let collections = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode([launchFolders()]))
            as? [Any])
        let kept: [Any] = [["entries": "none"]] + collections + [["name": "launch_folders", "entries": []]]
        defaults.set(try JSONSerialization.data(withJSONObject: kept), forKey: IndicatorEngine.collectionsCacheKey)
        XCTAssertEqual(IndicatorEngine.cachedSet(in: defaults).collections.all, [launchFolders()])
        defaults.set(unreadable, forKey: IndicatorEngine.baselineCacheKey)
        XCTAssertEqual(IndicatorEngine.cachedBaseline(in: defaults), [mine])
        XCTAssertTrue(IndicatorEngine.cachedSet(in: makeDefaults())
            .isIdentical(to: IndicatorSet(Indicator.defaults)), "None kept yet")
    }

    /// The indicators stay an array under the key Mac Monitor 3.3 and earlier read, so one opened after this keeps
    /// reading them, and the collections are kept beside them under a key of their own.
    func testTheCacheKeepsTheIndicatorsAsAnArray() throws {
        let defaults = makeDefaults()
        let set = try makeSavedIndicatorSet()
        set.load()
        let engine = IndicatorEngine(defaults: defaults, transport: transport(to: set))
        let request = IndicatorRequest(.setCollections, indicators: [collectionUser("Uses")],
                                       collections: [launchFolders()])
        XCTAssertEqual(send(request, through: engine)?.status, .ok)
        let cached = try XCTUnwrap(defaults.data(forKey: IndicatorEngine.cacheKey))
        XCTAssertEqual(try JSONDecoder().decode([Indicator].self, from: cached), engine.indicators)
        let collections = try XCTUnwrap(defaults.data(forKey: IndicatorEngine.collectionsCacheKey))
        XCTAssertEqual(try JSONDecoder().decode([IndicatorCollection].self, from: collections), [launchFolders()])
        XCTAssertTrue(IndicatorEngine.cachedSet(in: defaults).isIdentical(to: engine.indicatorSet))
    }
}
