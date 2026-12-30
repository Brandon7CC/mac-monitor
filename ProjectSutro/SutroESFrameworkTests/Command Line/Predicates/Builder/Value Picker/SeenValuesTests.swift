//
//  SeenValuesTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/15/26.
//

import XCTest
import CoreData
@testable import SutroESFramework


/// The values a key path has in the event store, counted with one grouped fetch.
final class SeenValuesTests: XCTestCase {
    /// For every key path it counts, the counts are what the events' records have: each record of the key's event type
    /// that has a value counts once for it, and "" counts where the record writes it. A column of the process's counts
    /// network flows' records too. A process with no executable writes "" for its code signing type.
    func testCountsMatchTheRecords() throws {
        var messages = try SyntheticCorpus.records().filter { $0.variant.name == "full" }.map(\.message)
        var bare = try XCTUnwrap(messages.first { $0.es_event_type == "ES_EVENT_TYPE_NOTIFY_EXEC" })
        bare.process.executable = nil
        messages.append(bare)
        let records = try messages.map(export)
        let store = try makeExportStore(messages)
        let entity = try XCTUnwrap(store.managedObjectModel.entitiesByName["ESMessage"])
        let sources = Set(StoreNarrowing.columns.keys).union(StoredEventValues.keyPaths)
            .reduce(into: [String: SeenValues.Source]()) { $0[$1] = SeenValues.source(of: $1, in: entity) }
        XCTAssertNotNil(sources["event.close.file_type"])
        XCTAssertNotNil(sources["process.codesigning_type"])
        for uncounted in ["event.exec.env", "process.process_age_ms", "mach_time", "process.audit_token_string"] {
            XCTAssertNil(sources[uncounted], uncounted)
        }
        XCTAssertTrue(records.contains { $0["es_event_type"] == nil }, "no network flow to count")
        let context = store.newBackgroundContext()
        for (keyPath, source) in sources.sorted(by: { $0.key < $1.key }) {
            var expected: [String: Int] = [:]
            for record in records where source.holdsFlows
                || (record["es_event_type"] as? String)?.hasPrefix("ES_EVENT_TYPE_") == true {
                switch (record as NSDictionary).value(forKeyPath: keyPath) {
                case let text as String: expected[text, default: 0] += 1
                case let number as NSNumber: expected[number.stringValue, default: 0] += 1
                default: break
                }
            }
            let counted = try context.performAndWait { try SeenValues.count(keyPath, in: context) }
            let seen = try XCTUnwrap(counted, keyPath)
            XCTAssertEqual(Dictionary(uniqueKeysWithValues: seen.map { ($0.value, $0.count) }), expected, keyPath)
        }
        let signing = try context.performAndWait { try SeenValues.count("process.codesigning_type", in: context) }
        XCTAssertEqual(signing?.first { $0.value == "" }?.count, 1)
    }

    /// The names of a number's bits are counted from the stored number: each name once for each event whose record
    /// lists it, as the records have them.
    func testBitNamesCountAsTheRecordsList() throws {
        let messages = try SyntheticCorpus.records().filter { $0.variant.name == "full" }.map(\.message)
        let records = try messages.map(export)
        let store = try makeExportStore(messages)
        let entity = try XCTUnwrap(store.managedObjectModel.entitiesByName["ESMessage"])
        let named = ["codesigning_flag_names", "protection_names", "max_protection_names", "flag_names"]
        let keyPaths = RecordKeyPaths.shared.nodes.keys.filter { keyPath in
            named.contains { keyPath.hasSuffix("." + $0) } && SeenValues.source(of: keyPath, in: entity) != nil
        }
        XCTAssertTrue(keyPaths.contains("process.codesigning_flag_names"))
        XCTAssertTrue(keyPaths.contains("event.mmap.protection_names"))
        let context = store.newBackgroundContext()
        for keyPath in keyPaths.sorted() {
            var expected: [String: Int] = [:]
            for record in records where (record["es_event_type"] as? String)?.hasPrefix("ES_EVENT_TYPE_") == true {
                for name in (record as NSDictionary).value(forKeyPath: keyPath) as? [String] ?? [] {
                    expected[name, default: 0] += 1
                }
            }
            let counted = try context.performAndWait { try SeenValues.count(keyPath, in: context) }
            let seen = try XCTUnwrap(counted, keyPath)
            XCTAssertEqual(Dictionary(uniqueKeysWithValues: seen.map { ($0.value, $0.count) }), expected, keyPath)
        }
    }

    /// The most common value comes first, and a key path a grouped fetch can't count has none.
    func testOrderAndUncountedKeys() throws {
        var messages = try SyntheticCorpus.records().filter { $0.variant.name == "full" }.map(\.message)
        messages = messages.map { message in
            var copy = message
            copy.process.signing_id = message.es_event_type == "ES_EVENT_TYPE_NOTIFY_EXEC" ? "rare" : "common"
            return copy
        }
        let store = try makeExportStore(messages)
        let context = store.newBackgroundContext()
        let seen = try context.performAndWait { try SeenValues.count("process.signing_id", in: context) }
        XCTAssertEqual(seen?.map(\.value), ["common", "rare"])
        XCTAssertNil(try context.performAndWait { try SeenValues.count("lineage.parent.signing_id", in: context) })
        XCTAssertNil(try context.performAndWait { try SeenValues.count("event.exec.env", in: context) })
        XCTAssertNil(try context.performAndWait { try SeenValues.count("mach_time", in: context) })
    }
}
