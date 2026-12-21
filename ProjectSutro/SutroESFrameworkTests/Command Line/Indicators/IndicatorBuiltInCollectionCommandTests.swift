//
//  IndicatorBuiltInCollectionCommandTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/16/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - macmonitor indicators and the pack's collections
/// `macmonitor indicators` end to end on a Mac whose indicator pack carries a collection: `export` and
/// `list --format json` write a file that stands alone, with the pack's collection expanded and none of it listed as
/// the Mac's own, `show` expands it, and `add` takes a predicate that names it. A Mac whose pack has none refuses the
/// name.
final class IndicatorBuiltInCollectionCommandTests: XCTestCase {
    private var savedMutes = SavedMuteSet(testing: MuteStore(directory: URL(fileURLWithPath: "/nonexistent")))
    private var savedIndicators: SavedIndicatorSet?
    /// The pack the Mac's set has, with `launch_folders` and an indicator that uses it.
    private var pack: IndicatorPack!

    /// A mute set, and an indicator set whose pack carries a collection, in fresh directories.
    ///
    /// - Throws: If a directory or the pack can't be made.
    override func setUpWithError() throws {
        try super.setUpWithError()
        pack = try IndicatorPackCollectionTests.pack()
        savedMutes = SavedMuteSet(testing: try makeMuteStore())
        savedIndicators = SavedIndicatorSet(directory: try makeIndicatorDirectory(), owner: getuid(),
                                            linked: IndicatorBaseline(installed: pack, source: .linked))
        savedIndicators?.load()
    }

    /// Run one indicators command against this test's sets and wait for it.
    ///
    /// - Parameters:
    ///   - invocation: The command.
    ///   - set: The indicator set: this test's unless given.
    /// - Returns: What it did.
    private func run(_ invocation: IndicatorInvocation, on set: SavedIndicatorSet? = nil) -> IndicatorRun {
        runIndicators(invocation, savedMutes: savedMutes, savedIndicators: set ?? savedIndicators!)
    }

    /// An export of the Mac's indicators expands what names the pack's collection, so a Mac without that pack can
    /// import it, and carries no collection, and `list --format json` writes the same file.
    func testExportExpandsThePacksCollection() throws {
        let exported = run(.export())
        XCTAssertNil(exported.failure, "\(exported.errors)")
        let contents = try IndicatorExchange.contents(from: Data(exported.output.utf8))
        XCTAssertEqual(contents.indicators.map(\.rule), [.event(try IndicatorPackCollectionTests.expanded)])
        XCTAssertTrue(contents.collections.isEmpty)
        XCTAssertFalse(exported.output.contains("$launch_folders"))
        XCTAssertEqual(run(.list(format: .json)).output, exported.output)
        let named = run(.export([pack.indicators[0].name]))
        XCTAssertEqual(try IndicatorExchange.contents(from: Data(named.output.utf8)).indicators.map(\.rule),
                       [.event(try IndicatorPackCollectionTests.expanded)])
    }

    /// An indicator of one's own that names the pack's collection exports expanded too, beside the Mac's own
    /// collections it uses.
    func testAnOwnIndicatorExportsExpandedBesideTheMacsCollections() throws {
        let mine = launchFolders("mine")
        let reply = savedIndicators!.send(IndicatorRequest(
            .setCollections, indicators: [collectionUser("Packed", comparing: "process.executable.path"),
                                          collectionUser("Own", comparing: "process.executable.path", in: "mine")],
            collections: [mine]))
        XCTAssertEqual(reply.status, .ok, reply.failure ?? "")
        let contents = try IndicatorExchange.contents(from: Data(run(.export()).output.utf8))
        XCTAssertEqual(contents.collections, try IndicatorCollections([mine]))
        let rules = Dictionary(uniqueKeysWithValues: contents.indicators.map { ($0.name, $0.rule) })
        XCTAssertEqual(rules["Packed"]?.collectionNames, [])
        XCTAssertEqual(rules["Own"]?.collectionNames, ["mine"])
    }

    /// `show` expands the pack's collection in a rule that names it, and `add` takes a predicate that names it on a Mac
    /// whose pack carries it. On a Mac whose pack doesn't, `add` refuses the name.
    func testShowAndAddKnowThePacksCollection() throws {
        let shown = run(.show([pack.indicators[0].name]))
        XCTAssertNil(shown.failure, "\(shown.errors)")
        XCTAssertTrue(shown.output.contains(pack.indicators[0].name), shown.output)

        let predicate = #"es_event_type == "ES_EVENT_TYPE_NOTIFY_EXEC" AND target_path IN $launch_folders"#
        let added = run(.add(name: "Uses the pack's", predicate: predicate))
        XCTAssertNil(added.failure, "\(added.errors)")
        let listed = savedIndicators!.send(IndicatorRequest(.list)).indicators
        XCTAssertTrue(listed.contains { $0.name == "Uses the pack's" })

        let plain = try makeSavedIndicatorSet()
        plain.load()
        let refused = run(.add(name: "Uses the pack's", predicate: predicate), on: plain)
        XCTAssertEqual(refused.failure?.exit, .dataError, "\(refused.errors)")
    }
}
