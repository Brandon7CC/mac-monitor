//
//  IndicatorSetTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Indicators with their collections, as Mac Monitor reads them
/// Pins every reader of a Mac's indicators that takes their collections with them (``IndicatorSet``): an indicator
/// that uses a collection matches, is offered, narrows a search, is starved by a field filter, exports and says what
/// it runs on exactly as its expanded twin does, while what's shown, its hit included, is the indicator as written.
final class IndicatorSetTests: XCTestCase {
    /// Every exec.
    private static let everyExec = CompiledIndicatorsTests.everyExec

    /// - Parameter entries: The collection's entries: every absolute path unless given.
    /// - Returns: The Mac's collections: only one, named `paths`.
    /// - Throws: Never, for one collection.
    private func collections(_ entries: [IndicatorCollection.Entry] = [.init(.prefix, "/")]) throws
        -> IndicatorCollections {
        try IndicatorCollections([IndicatorCollection(name: "paths", holds: .paths, entries: entries)])
    }

    /// An indicator of someone's own that runs on an exec from one of `$paths`, and its twin: the same indicator
    /// with its rule written out.
    ///
    /// - Returns: Both.
    /// - Throws: When the rule can't be expanded.
    private func usesAndTwin() throws -> (uses: Indicator, twin: Indicator) {
        let uses = ownIndicator("Runs from a path", Self.everyExec + " AND target_path IN $paths")
        let twin = try uses.expanded(with: collections())
        XCTAssertNotEqual(twin.predicate, uses.predicate, "The twin is written out")
        XCTAssertEqual(twin.id, uses.id)
        return (uses, twin)
    }

    /// - Returns: The synthetic corpus's first exec.
    /// - Throws: The error making the corpus, or a failure when it has no exec.
    private func exec() throws -> Message {
        try XCTUnwrap(SyntheticCorpus.records().map(\.message)
            .first { $0.es_event_type == "ES_EVENT_TYPE_NOTIFY_EXEC" })
    }

    /// Mac Monitor's own matching finds the event its twin finds, and what it finds is the indicator as written,
    /// `$paths` and all, which Event Facts shows and copies. A collection that doesn't hold the path finds nothing,
    /// and so does a set without the collection.
    func testItMatchesAsItsTwinAndShowsItsOwnText() throws {
        let (uses, twin) = try usesAndTwin()
        let set = IndicatorSet([uses], collections: try collections())
        let elsewhere = IndicatorSet([uses], collections: try collections([.init(.literal, "/no/such/program")]))
        try withEventStore([try exec()]) { _, stored in
            XCTAssertEqual(IndicatorMatcher([twin]).matches(stored[0]).map(\.id), [uses.id])
            XCTAssertEqual(IndicatorMatcher(set).matches(stored[0]), [uses])
            XCTAssertEqual(EventIndicatorMatcher(set).matches(stored[0]), [uses])
            XCTAssertEqual(IndicatorMatcher(elsewhere).matches(stored[0]), [])
            XCTAssertEqual(IndicatorMatcher([uses]).matches(stored[0]), [], "Without its collection it matches nothing")
        }
        XCTAssertEqual(IndicatorMatcher(set).order.map(\.predicate), [uses.predicate])
        XCTAssertTrue(try XCTUnwrap(EventIndicatorMatcher(set).order.first?.predicate).hasSuffix("IN $paths"))
    }

    /// An export lists it as it lists its twin, byte for byte, and its hit compares the indicator as written with
    /// Mac Monitor's own: one that ships using a collection isn't edited, which its written out twin would be.
    func testItExportsAsItsTwin() throws {
        let (uses, twin) = try usesAndTwin()
        let message = try exec()
        let model = try XCTUnwrap(ExportEncoder.model)
        let set = IndicatorSet([uses], collections: try collections())
        let line = ExportEncoder(model: model, indicators: set).line(for: message)
        XCTAssertEqual(line, ExportEncoder(model: model, indicators: [twin]).line(for: message))
        let record = try XCTUnwrap(JSONSerialization.jsonObject(with: line) as? NSDictionary)
        XCTAssertEqual((record["indicators"] as? [NSDictionary])?.compactMap { $0["name"] as? String }, [uses.name])

        try withEventStore([message]) { _, stored in
            let hit = try XCTUnwrap(RecordIndicators(set, shipped: [uses.id: uses]).entries(for: stored[0])?.first)
            XCTAssertTrue(hit.isDefault)
            XCTAssertFalse(hit.edited)
            XCTAssertEqual(RecordIndicators([twin], shipped: [uses.id: uses]).entries(for: stored[0])?.first?.edited,
                           true, "The twin's rule isn't the one Mac Monitor ships")
        }
    }

    /// The Filters sheet offers it as it offers its twin, and its problems are checked with the collections: one
    /// naming a collection the Mac doesn't have, or using one the wrong way, says so and isn't offered.
    func testItIsOfferedAndCheckedWithItsCollections() throws {
        let (uses, twin) = try usesAndTwin()
        let missing = ownIndicator("Missing", Self.everyExec + " AND target_path IN $missing")
        let wrongField = ownIndicator("Wrong field", Self.everyExec + " AND process.executable.name IN $paths")
        let set = IndicatorSet([uses, missing, wrongField], collections: try collections())
        XCTAssertEqual(IndicatorSelection.offered(set), [uses])
        XCTAssertEqual(IndicatorSelection.offered([twin]), [twin])
        XCTAssertEqual(IndicatorSelection.offered([uses, missing]), [], "Without the collections neither can be used")

        XCTAssertNil(uses.problem(with: set.collections))
        XCTAssertNil(uses.sensorProblem(with: set.collections))
        XCTAssertEqual(uses.problem(with: IndicatorCollections()), "There's no collection named $paths.")
        XCTAssertEqual(missing.problem(with: set.collections), "There's no collection named $missing.")
        XCTAssertEqual(missing.sensorProblem(with: set.collections), "There's no collection named $missing.")
        XCTAssertEqual(wrongField.problem(with: set.collections),
                       "$paths has prefix entries, which match paths, but process.executable.name isn't a path.")
        XCTAssertNil(twin.problem(with: IndicatorCollections()), "Its twin names none")
    }

    /// A search for its events narrows the store as one for its twin's does, and an event without verdicts lists it
    /// once its collection holds the event's path.
    func testASearchNarrowsAndReadsAsForItsTwin() throws {
        let (uses, twin) = try usesAndTwin()
        let set = IndicatorSet([uses], collections: try collections())
        let search = try XCTUnwrap(StreamFilter.Predicate.listing([uses.id], for: .search))
        let narrowed = try XCTUnwrap(search.storePredicate(listing: set)?.predicateFormat)
        XCTAssertEqual(narrowed, search.storePredicate(listing: [twin])?.predicateFormat)
        XCTAssertNotEqual(narrowed, search.storePredicate(listing: [uses])?.predicateFormat,
                          "Without its collection it matches no event now")
        try withEventStore([try exec()]) { _, stored in
            XCTAssertTrue(try search.searching(indicators: set) { try search.evaluate(on: stored[0]) })
            XCTAssertTrue(try search.searching(indicators: [twin]) { try search.evaluate(on: stored[0]) })
            XCTAssertFalse(try search.searching(indicators: [uses]) { try search.evaluate(on: stored[0]) })
        }
    }

    /// A field filter starves its rule as it starves its twin's, Settings and `macmonitor stream` say so, and one
    /// whose uses can't be expanded never runs, so it isn't named.
    func testAFieldFilterStarvesItAsItsTwin() throws {
        let filter = FieldFilter.modifiedCloses
        let uses = ownIndicator("Read and closed",
                                "event.close != nil AND event.close.modified == NO AND target_path IN $paths")
        let set = IndicatorSet([uses], collections: try collections())
        let twin = try uses.expanded(with: set.collections)
        let conflicts = FieldFilter.conflicts(of: [filter], with: set)
        XCTAssertEqual(conflicts, FieldFilter.conflicts(of: [filter], with: [twin]))
        XCTAssertEqual(conflicts.map(\.indicator), [uses.id])
        XCTAssertEqual(FieldFilter.conflicts(of: [filter], with: [uses]), [])
        XCTAssertEqual(StreamCommand.starvedIndicators(echoed: [filter.rawValue], indicators: set).count, 1)
    }

    /// About reads the event types of its expanded rule, as for its twin.
    func testAboutSaysWhatItRunsOn() throws {
        let (uses, twin) = try usesAndTwin()
        let runsOn = { (about: IndicatorAbout) in about.rows.first { $0.name == "Runs on" }?.value }
        let about = IndicatorAbout(uses, baseline: [], pack: nil, collections: try collections())
        XCTAssertEqual(runsOn(about), "exec")
        XCTAssertEqual(runsOn(about), runsOn(IndicatorAbout(twin, baseline: [], pack: nil)))
    }

    /// Each collection says the indicators that use it, and how many: 0 for one none uses. A name no collection has
    /// isn't counted, and an indicator that uses one twice counts once.
    func testEachCollectionSaysWhatUsesIt() throws {
        let twice = ownIndicator("Twice", #"target_path IN $launch_folders OR "#
                                    + "process.executable.path IN $launch_folders")
        let set = IndicatorSet([collectionUser("Launched"), twice, collectionUser("Missing", in: "missing"),
                                ownIndicator("Plain", CompiledIndicatorsTests.everyExec)],
                               collections: try IndicatorCollections([launchFolders(), programNames()]))
        XCTAssertEqual(set.users(of: "launch_folders").map(\.name), ["Launched", "Twice"])
        XCTAssertEqual(set.users(of: "programs"), [])
        XCTAssertEqual(set.useCounts, ["launch_folders": 2, "programs": 0])
        XCTAssertEqual(IndicatorSet().useCounts, [:])
    }
}
