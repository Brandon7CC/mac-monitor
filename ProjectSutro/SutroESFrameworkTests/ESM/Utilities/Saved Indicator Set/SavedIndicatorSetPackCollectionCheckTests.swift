//
//  SavedIndicatorSetPackCollectionCheckTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/16/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Checking a pack that carries collections
/// Pins the reply to a check of a pack that adds collections to a Mac whose pack has none, which Settings reads as a
/// set of its own: the collections come with it, so every form that names one expands. A pack that only moves values
/// into a collection, leaving each expanded predicate as it was, changes nothing, in the offer Settings shows and in
/// what `macmonitor indicators pack check` lists.
final class SavedIndicatorSetPackCollectionCheckTests: XCTestCase {
    /// The Mac's set, whose pack has release 1: the indicator with its predicate expanded and no collection.
    private var set: SavedIndicatorSet!
    /// Release 1.
    private var current: IndicatorPack!

    /// A loaded set whose pack carries no collection.
    ///
    /// - Throws: If the directory or the pack can't be made.
    override func setUpWithError() throws {
        try super.setUpWithError()
        current = try IndicatorPackCollectionTests.pack(collections: [])
        set = SavedIndicatorSet(directory: try makeIndicatorDirectory(), owner: getuid(),
                                linked: IndicatorBaseline(installed: current, source: .linked))
        set.load()
    }

    /// Release 2: the same indicator, with its form and the collection `launch_folders`.
    ///
    /// - Returns: The pack, as a verifier would hand it over.
    /// - Throws: If the payload can't be made.
    private func next() throws -> VerifiedIndicatorPack {
        let folders = try IndicatorPackCollectionTests.wire(IndicatorPackCollectionTests.folders)
        let payload = try packPayload(sequence: 2, current.indicators) { object in
            var entries = object["indicators"] as? [[String: Any]] ?? []
            entries[0]["predicateWithCollections"] = IndicatorPackCollectionTests.form
            object["indicators"] = entries
            object["collections"] = [folders]
        }
        return verified(payload)
    }

    /// The check's reply names the collections the next pack adds and the settled baseline, so a reader of it
    /// expands and checks each indicator the way the pack would run it.
    func testACheckCarriesTheCollectionsTheNextPackAdds() throws {
        XCTAssertNil(set.send(IndicatorRequest(.list)).builtInCollections)
        let preview = set.take(try next(), installs: false)
        XCTAssertEqual(preview.status, .ok, preview.failure ?? "")
        XCTAssertFalse(preview.changed)
        XCTAssertEqual(preview.builtInCollections?.map(\.name), ["launch_folders"])
        XCTAssertEqual(preview.baseline?.first?.rule, .event(IndicatorPackCollectionTests.form))
        let seen = IndicatorSet(preview)
        XCTAssertEqual(seen.available.names, ["launch_folders"])
        XCTAssertEqual(seen.conflicts, [])
        for indicator in seen.indicators {
            XCTAssertNil(indicator.problem(with: seen.available), indicator.name)
        }
        XCTAssertEqual(try seen.indicators.first?.rule.expanded(with: seen.available),
                       .event(try IndicatorPackCollectionTests.expanded))
        XCTAssertEqual(seen.enabledEventPredicates.map(\.predicate), [try IndicatorPackCollectionTests.expanded])
    }

    /// A collection of the Mac's with the name the next pack adds wins in the check too: the baseline it lists is
    /// the expanded predicate, and the pack's collection is a conflict.
    func testACheckSettlesTheBaselineAgainstTheMacsCollections() throws {
        let mine = launchFolders(entries: [.init(.subpath, "/tmp")])
        XCTAssertEqual(set.send(IndicatorRequest(.setCollections, collections: [mine])).status, .ok)
        let preview = set.take(try next(), installs: false)
        XCTAssertEqual(preview.baseline?.first?.rule, .event(try IndicatorPackCollectionTests.expanded))
        XCTAssertEqual(IndicatorSet(preview).conflicts, ["launch_folders"])
        XCTAssertEqual(IndicatorSet(preview).available["launch_folders"], mine)
    }

    /// Installing the pack leaves the Mac with the same baseline and collections the check listed.
    func testTheCheckIsWhatInstallingLeaves() throws {
        let preview = set.take(try next(), installs: false)
        let installed = set.take(try next())
        XCTAssertTrue(installed.changed)
        XCTAssertEqual(installed.baseline, preview.baseline)
        XCTAssertEqual(installed.builtInCollections, preview.builtInCollections)
        XCTAssertEqual(installed.indicators, preview.indicators)
    }

    /// A pack that only moves values into a collection changes nothing: the offer lists no change and the command's
    /// confirmation counts none. The same pack with another predicate is a change in both.
    func testMovingValuesIntoACollectionIsNotAChange() throws {
        let listed = set.send(IndicatorRequest(.list))
        let preview = set.take(try next(), installs: false)
        XCTAssertNotEqual(preview.indicators.first?.rule, listed.indicators.first?.rule, "Spelled apart")
        let before = IndicatorSet(listed).available
        let offer = try XCTUnwrap(IndicatorPackOffer(preview, over: listed.indicators, collections: before,
                                                     pack: set.packStatus))
        XCTAssertEqual(offer.changed, [])
        XCTAssertEqual(offer.effect, "changes none of this Mac's indicators")
        let change = IndicatorSetChange(from: listed.indicators, to: preview.indicators, collections: before,
                                        nextCollections: IndicatorSet(preview).available)
        XCTAssertEqual(change.changed, 0)
        XCTAssertTrue(change.isEmpty)
        XCTAssertEqual(change.shippedReplaced, [])

        var other = preview
        other.indicators[0].severity = .high
        XCTAssertEqual(try XCTUnwrap(IndicatorPackOffer(other, over: listed.indicators, collections: before,
                                                        pack: set.packStatus)).changed.count, 1)
        XCTAssertEqual(IndicatorSetChange(from: listed.indicators, to: other.indicators, collections: before,
                                          nextCollections: IndicatorSet(other).available).changed, 1)
    }
}
