//
//  IndicatorPackCollectionTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/16/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Collections in an indicator pack
/// Pins how a pack carries collections: the top-level `collections` array and an entry's `predicateWithCollections`,
/// when this build runs the form and when it falls back to the expanded predicate, that an indicator nobody edited is
/// never read as edited either way, that Mac Monitor 3.3 reads the same payload and ignores both keys, and that a
/// Mac's own collection of the same name wins.
final class IndicatorPackCollectionTests: XCTestCase {
    /// The identity of the indicator that uses the collection.
    static let user = "6D4D0F1D-0000-4000-8000-0000000000A1"
    /// The form: the exec's target in the pack's collection.
    static let form = #"es_event_type == "ES_EVENT_TYPE_NOTIFY_EXEC" AND target_path IN $launch_folders"#

    /// The collection the pack carries: the launch folders.
    static let folders = IndicatorCollection(name: "launch_folders", description: "Where launchd reads property lists.",
                                             holds: .paths, entries: [.init(.subpath, "/Library/LaunchAgents"),
                                                                      .init(.homeSubpath, "Library/LaunchAgents")])

    /// The form expanded with ``folders``, as a pack ships its `predicate`.
    static var expanded: String {
        get throws { try IndicatorCollections([folders]).expanded(form) }
    }

    /// The form expanded with the collection `launchFolders()`, as a pack ships its `predicate`.
    private var expanded: String { get throws { try Self.expanded } }

    /// A pack's payload as JSON.
    ///
    /// - Parameters:
    ///   - entries: Its indicators, as JSON objects.
    ///   - collections: The collections it carries, or `nil` for a pack with no `collections` key.
    /// - Returns: The payload's bytes.
    static func payload(_ entries: [[String: Any]], collections: [Any]?) throws -> Data {
        let pack: [String: Any] = ["sequence": 1, "published": "2026-12-16T09:35:16Z",
                                   "commit": String(repeating: "a", count: 40), "min_engine": "3.2.0",
                                   "core": [Self.user], "retired": []]
        var file: [String: Any] = ["format": IndicatorExchange.format, "version": 2, "pack": pack,
                                   "indicators": entries]
        file["collections"] = collections
        return try JSONSerialization.data(withJSONObject: file)
    }

    /// An entry that runs on an exec, as a pack ships one.
    ///
    /// - Parameters:
    ///   - predicate: Its expanded predicate.
    ///   - form: The same predicate with its collections named, or `nil` for an entry without.
    /// - Returns: The entry.
    static func entry(_ predicate: String, form: String? = form) -> [String: Any] {
        var entry: [String: Any] = ["id": Self.user, "revision": 1, "minEngine": "3.2.0", "name": "Runs from a folder",
                                    "description": "", "severity": "low", "isEnabled": true, "symbol": "star",
                                    "color": "red", "tableMarks": ["dot"], "tactic": "stealth",
                                    "predicate": predicate]
        entry["predicateWithCollections"] = form
        return entry
    }

    /// A collection as a pack carries it.
    ///
    /// - Parameter collection: The collection.
    /// - Returns: Its JSON object.
    static func wire(_ collection: IndicatorCollection) throws -> [String: Any] {
        try XCTUnwrap(try JSONSerialization.jsonObject(with: JSONEncoder().encode(collection)) as? [String: Any])
    }

    /// A pack with the entry and the collection `launch_folders`, unless given others.
    static func pack(_ entries: [[String: Any]]? = nil, collections: [IndicatorCollection]? = nil) throws
        -> IndicatorPack {
        let listed = try (collections ?? [folders]).map(wire)
        return try IndicatorPack.decode(try payload(try entries ?? [entry(try expanded)], collections: listed))
    }

    private func payload(_ entries: [[String: Any]], collections: [Any]?) throws -> Data {
        try Self.payload(entries, collections: collections)
    }

    private func entry(_ predicate: String, form: String? = form) -> [String: Any] { Self.entry(predicate, form: form) }

    private func wire(_ collection: IndicatorCollection) throws -> [String: Any] { try Self.wire(collection) }

    private func pack(_ entries: [[String: Any]]? = nil, collections: [IndicatorCollection]? = nil) throws
        -> IndicatorPack {
        try Self.pack(entries, collections: collections)
    }

    /// A pack with no `collections` key and no form reads as it did: every predicate expanded, no collections.
    func testPackWithoutTheNewKeysReadsAsBefore() throws {
        let pack = try IndicatorPack.decode(try payload([entry(try expanded, form: nil)], collections: nil))
        XCTAssertTrue(pack.collections.isEmpty)
        XCTAssertEqual(pack.indicators.first?.rule, .event(try expanded))
        XCTAssertNil(pack.indicators.first?.expandedRule)
    }

    /// An entry with its form, in a pack that carries every collection the form names, runs the form and keeps the
    /// expanded predicate as the one 3.3 runs.
    func testAFormWithItsCollectionsIsUsed() throws {
        let pack = try pack()
        XCTAssertEqual(pack.collections.names, ["launch_folders"])
        XCTAssertEqual(pack.indicators.first?.rule, .event(Self.form))
        XCTAssertEqual(pack.indicators.first?.expandedRule, .event(try expanded))
        XCTAssertEqual(try pack.indicators.first?.rule.expanded(with: pack.collections), .event(try expanded))
    }

    /// A form that names a collection the pack doesn't carry falls back to the expanded predicate.
    func testAMissingCollectionFallsBack() throws {
        let pack = try pack(collections: [programNames()])
        XCTAssertEqual(pack.collections.names, ["programs"])
        XCTAssertEqual(pack.indicators.first?.rule, .event(try expanded))
        XCTAssertNil(pack.indicators.first?.expandedRule)
        let none = try IndicatorPack.decode(try payload([entry(try expanded)], collections: nil))
        XCTAssertEqual(none.indicators.first?.rule, .event(try expanded))
    }

    /// A form that doesn't expand to exactly the entry's predicate isn't used, and nor is one on an entry that isn't
    /// a rule on one event.
    func testAFormThatExpandsToSomethingElseFallsBack() throws {
        let other = try pack([entry(#"es_event_type == "ES_EVENT_TYPE_NOTIFY_EXEC""#)])
        XCTAssertEqual(other.indicators.first?.rule, .event(#"es_event_type == "ES_EVENT_TYPE_NOTIFY_EXEC""#))
        XCTAssertNil(other.indicators.first?.expandedRule)
        let sequence = try XCTUnwrap(try JSONSerialization.jsonObject(
            with: Data(IndicatorSequenceTests.packEntry.utf8)) as? [String: Any])
        let plain = try pack([entry(try expanded), sequence.merging(["predicateWithCollections": Self.form]) { $1 }])
        XCTAssertEqual(plain.indicators.last?.rule.kind, .sequence)
        XCTAssertNil(plain.indicators.last?.expandedRule)
    }

    /// A collection that fails the checks a Mac's own do is left out, so the entry that names it falls back, and the
    /// rest of the pack reads.
    func testACollectionThatFailsItsChecksIsLeftOut() throws {
        var broken = try wire(launchFolders())
        broken["name"] = "Launch Folders"
        let good = try wire(programNames())
        let data = try payload([entry(try expanded)], collections: [broken, good, ["name": 3]])
        let pack = try IndicatorPack.decode(data)
        XCTAssertEqual(pack.collections.names, ["programs"])
        XCTAssertEqual(pack.indicators.first?.rule, .event(try expanded))
    }

    /// Mac Monitor 3.3 reads a pack by the keys `format`, `version`, `pack` and `indicators`, and an entry's
    /// `predicate`. The same payload reads there, with the expanded predicate and none of the new keys.
    func testMacMonitor33ReadsTheSamePayload() throws {
        struct Pack33: Decodable {
            struct Entry33: Decodable {
                let id: UUID
                let name: String
                let predicate: String
            }
            let format: String
            let version: Int
            let indicators: [Entry33]
        }
        let data = try payload([entry(try expanded)], collections: [try wire(launchFolders())])
        let old = try JSONDecoder().decode(Pack33.self, from: data)
        XCTAssertEqual(old.indicators.map(\.predicate), [try expanded])
        XCTAssertEqual(old.version, 2)
        XCTAssertFalse(try expanded.contains("$"))
    }

    /// An indicator nobody edited is never read as edited, spelled as the form, as the expanded predicate, or as the
    /// pack's other spelling, while one with a different rule is.
    func testAnUneditedPackIndicatorIsNotModified() throws {
        let shipped = try XCTUnwrap(try pack().indicators.first)
        var asExpanded = shipped
        asExpanded.rule = try XCTUnwrap(shipped.expandedRule)
        asExpanded.expandedRule = nil
        XCTAssertTrue(asExpanded.sameIndicator(as: shipped))
        XCTAssertTrue(asExpanded.hasSameRule(as: shipped))
        XCTAssertTrue(shipped.sameIndicator(as: shipped))
        var edited = shipped
        edited.rule = .event(#"es_event_type == "ES_EVENT_TYPE_NOTIFY_EXEC" AND target_path IN $other"#)
        edited.expandedRule = nil
        XCTAssertFalse(edited.sameIndicator(as: shipped))
        XCTAssertFalse(edited.hasSameRule(as: shipped))
    }

    /// Settling a saved set spells an unedited indicator as the form, unless a collection of the Mac's has the name
    /// of one the form names, as the expanded predicate. Neither reads as edited.
    func testSavedIndicatorsSettleOnTheFormOrFallBack() throws {
        let pack = try pack()
        let shipped = try XCTUnwrap(pack.indicators.first)
        var saved = SavedIndicators([shipped], defaults: pack.indicators)
        saved.indicators[0].rule = try XCTUnwrap(shipped.expandedRule)
        saved.settleShipped()
        XCTAssertEqual(saved.indicators[0].rule, shipped.rule)

        try saved.collections.set(launchFolders(entries: [.init(.subpath, "/tmp")]))
        saved.settleShipped()
        XCTAssertEqual(saved.indicators[0].rule, shipped.expandedRule)
        XCTAssertTrue(saved.indicators[0].sameIndicator(as: shipped))
        XCTAssertEqual(saved.indicators[0].id, shipped.id)
    }

    /// A pack's collections come with its baseline, and the collections of the build's own indicators are none.
    func testTheBaselineCarriesThePacksCollections() throws {
        let baseline = IndicatorBaseline(installed: try pack())
        XCTAssertEqual(baseline.collections.names, ["launch_folders"])
        XCTAssertTrue(IndicatorBaseline(linked: []).collections.isEmpty)
        let avoided = baseline.indicators(avoiding: ["launch_folders"])
        XCTAssertEqual(avoided.first?.rule, .event(try expanded))
        XCTAssertEqual(baseline.indicators(avoiding: ["programs"]).first?.rule, .event(Self.form))
    }

    /// The pack the build links in loads, with its collections built in, and every indicator in it that names one
    /// has all of them.
    func testTheLinkedPackStillLoads() throws {
        let linked = LinkedIndicatorPack.pack
        XCTAssertFalse(linked.indicators.isEmpty)
        XCTAssertEqual(Indicator.defaults, linked.indicators)
        for indicator in linked.indicators {
            XCTAssertTrue(Set(linked.collections.names).isSuperset(of: indicator.rule.collectionNames))
            XCTAssertNoThrow(try indicator.rule.expanded(with: linked.collections))
        }
    }
}
