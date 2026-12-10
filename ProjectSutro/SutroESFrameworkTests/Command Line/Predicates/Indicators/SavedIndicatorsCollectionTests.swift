//
//  SavedIndicatorsCollectionTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Saving collections
/// Pins how the Mac's collections are saved: as entries of kind `collection` in a version 1 file, each with every
/// key, read back identical. One that doesn't decode or pass its checks is kept as it was saved and written back, and
/// Mac Monitor 3.1 to 3.3, which read each such entry as an indicator of a kind they don't know, keep every one.
final class SavedIndicatorsCollectionTests: XCTestCase {
    /// A collection of hosts that ignores case.
    private let hosts = IndicatorCollection(name: "hosts", description: "Paste sites.", holds: .hosts,
                                            caseInsensitive: true, entries: [.init(.suffix, ".example.com")])

    /// The shipped indicators, one of someone's own that uses `$launch_folders`, and two collections.
    private var saved: SavedIndicators {
        get throws {
            SavedIndicators(Indicator.defaults + [collectionUser("Runs from a launch folder")],
                            collections: try IndicatorCollections([hosts, launchFolders()]))
        }
    }

    /// Each collection is an entry of kind `collection` after the indicators, in name order, with every key. The
    /// file stays version 1, and reads back with the same indicators and identical collections.
    func testCollectionsRoundTrip() throws {
        let saved = try saved
        let data = try XCTUnwrap(IndicatorFile(saved).encoded())
        let object = try jsonObject(data)
        XCTAssertEqual(object["version"] as? Int, 1)
        let entries = try XCTUnwrap((object["saved"] as? [String: Any])?["entries"] as? [[String: Any]])
        let written = Array(entries.suffix(2))
        XCTAssertFalse(entries.dropLast(2).contains { $0["kind"] as? String == "collection" })
        XCTAssertEqual(written.map { Set($0.keys) }, [["kind", "collection"], ["kind", "collection"]])
        XCTAssertEqual(written.map { $0["kind"] as? String }, ["collection", "collection"])
        let body = try XCTUnwrap(written[0]["collection"] as? [String: Any])
        XCTAssertEqual(Set(body.keys), ["name", "description", "holds", "caseInsensitive", "entries"])
        XCTAssertEqual(body["name"] as? String, "hosts")
        XCTAssertEqual(body["holds"] as? String, "hosts")
        XCTAssertEqual(body["caseInsensitive"] as? Bool, true)
        XCTAssertEqual(body["entries"] as? [[String: String]], [["kind": "suffix", "value": ".example.com"]])
        XCTAssertEqual((written[1]["collection"] as? [String: Any])?["entries"] as? [[String: String]],
                       [["kind": "subpath", "value": "/Library/LaunchAgents"],
                        ["kind": "home_subpath", "value": "Library/LaunchAgents"]])

        let read = try IndicatorFile.decode(data).saved
        XCTAssertEqual(read.indicators, saved.indicators)
        XCTAssertTrue(read.collections.isIdentical(to: saved.collections))
        XCTAssertEqual(read.undecodableCount, 0)
        XCTAssertEqual(read.unreadableCollectionCount, 0)
        XCTAssertTrue(read.isIdentical(to: saved))
    }

    /// A collection with an entry kind or a `holds` this build doesn't know isn't read at all, nor is one that fails
    /// its checks, has a name already taken, a value that isn't a string, or no body. Each is kept as it was saved,
    /// counted with the name it says, and written back after the readable ones. None stops an indicator reading.
    func testCollectionsThatDontReadAreKeptAsSaved() throws {
        let good = entry(["name": "launch_folders", "holds": "paths",
                          "entries": [["kind": "subpath", "value": "/Library/LaunchAgents"]]])
        let kept: [[String: Any]] = [
            entry(["name": "newer", "entries": [["kind": "subpath", "value": "/Library"],
                                               ["kind": "glob", "value": "*.plist"]]]),
            entry(["name": "registry", "holds": "registryKeys", "entries": [["kind": "literal", "value": "x"]]]),
            entry(["name": "Bad Name", "entries": [["kind": "literal", "value": "x"]]]),
            entry(["name": "empty", "entries": []]),
            entry(["name": "launch_folders", "entries": [["kind": "literal", "value": "/other"]]]),
            entry(["name": "numbers", "entries": [["kind": "literal", "value": 3]]]),
            ["kind": "collection"],
        ]
        let user = collectionUser("Runs from a launch folder")
        let userEntry = try jsonObject(encoding: user)
        let data = try JSONSerialization.data(withJSONObject: [
            "entries": [kept[0], userEntry, good] + kept.dropFirst(), "deleted": [],
        ])
        let read = try XCTUnwrap(SavedIndicators(data: data))
        XCTAssertEqual(read.collections.all.map(\.name), ["launch_folders"])
        XCTAssertNil(read.collections["newer"], "An entry kind it doesn't know refuses the whole collection")
        XCTAssertEqual(read.unreadableCollectionCount, kept.count)
        XCTAssertEqual(read.unreadableCollectionNames,
                       ["newer", "registry", "Bad Name", "empty", "launch_folders", "numbers"])
        XCTAssertEqual(read.undecodableCount, 0)
        XCTAssertEqual(read.indicators.first, user)

        let written = try XCTUnwrap(try jsonObject(XCTUnwrap(read.encoded()))["entries"] as? [Any])
        XCTAssertEqual(written.count, read.indicators.count + 1 + kept.count)
        XCTAssertTrue(NSArray(array: Array(written.suffix(kept.count))).isEqual(to: kept), "Kept as saved, in order")
        let again = try XCTUnwrap(SavedIndicators(data: XCTUnwrap(read.encoded())))
        XCTAssertEqual(again.unreadableCollectionCount, kept.count)
        XCTAssertTrue(again.isIdentical(to: read))
    }

    /// A body that isn't an object, a string, a number, null or an array, is kept as saved like any other collection
    /// that doesn't read, rather than stopping the Security Extension as it reads the file.
    func testABodyThatIsntAnObjectIsKeptAsSaved() throws {
        let bodies: [Any] = ["hosts", 3, NSNull(), [1, 2], true]
        let kept = bodies.map { ["kind": SavedIndicators.collectionKind, "collection": $0] }
        let data = try JSONSerialization.data(withJSONObject: ["entries": kept, "deleted": []])
        let read = try XCTUnwrap(SavedIndicators(data: data))
        XCTAssertTrue(read.collections.isEmpty)
        XCTAssertEqual(read.unreadableCollectionCount, kept.count)
        XCTAssertEqual(read.unreadableCollectionNames, [])
        let written = try XCTUnwrap(try jsonObject(XCTUnwrap(read.encoded()))["entries"] as? [Any])
        XCTAssertTrue(NSArray(array: Array(written.suffix(kept.count))).isEqual(to: kept), "Kept as saved, in order")
    }

    /// A collection or an entry with a key this build doesn't know isn't read, so it can't match differently here
    /// and lose the key on the next save: it's kept as saved, key and all, and counted with the name it says.
    func testACollectionWithAKeyItDoesntKnowIsKeptAsSaved() throws {
        let kept = [
            entry(["name": "with_imports", "imports": ["other_folders"],
                   "entries": [["kind": "subpath", "value": "/Library/LaunchAgents"]]]),
            entry(["name": "negated", "entries": [["kind": "literal", "value": "/bin/sh", "negated": true]]]),
        ]
        let data = try JSONSerialization.data(withJSONObject: ["entries": kept, "deleted": []])
        let read = try XCTUnwrap(SavedIndicators(data: data))
        XCTAssertTrue(read.collections.isEmpty)
        XCTAssertEqual(read.unreadableCollectionNames, ["with_imports", "negated"])
        let written = try XCTUnwrap(try jsonObject(XCTUnwrap(read.encoded()))["entries"] as? [Any])
        XCTAssertTrue(NSArray(array: Array(written.suffix(kept.count))).isEqual(to: kept),
                      "Kept as saved, every key included")
    }

    /// Mac Monitor 3.1 to 3.3 read a collection's entry as an indicator, refused by its kind: it's kept as an entry
    /// they can't read and written back after the rest. A file this build wrote and one of them saved again, after a
    /// change there, has every collection again when this build reads it.
    func testAnOlderBuildKeepsCollectionsAsEntriesItCantRead() throws {
        let saved = try saved
        let object = try jsonObject(XCTUnwrap(IndicatorFile(saved).encoded()))
        let entries = try XCTUnwrap((object["saved"] as? [String: Any])?["entries"] as? [[String: Any]])
        for entry in entries where entry["kind"] as? String == SavedIndicators.collectionKind {
            let data = try JSONSerialization.data(withJSONObject: entry)
            XCTAssertThrowsError(try JSONDecoder().decode(Indicator.self, from: data))
        }

        var older = try XCTUnwrap(SavedIndicators(object: object["saved"], defaults: Indicator.defaults,
                                                  retired: Indicator.retiredDefaults, readsCollections: false))
        XCTAssertEqual(older.undecodableCount, 2)
        XCTAssertTrue(older.collections.isEmpty)
        XCTAssertEqual(older.indicators, saved.indicators)
        older.indicators[0].isEnabled.toggle()

        let file = try IndicatorFile.decode(XCTUnwrap(IndicatorFile(older).encoded()))
        XCTAssertEqual(file.version, 1)
        XCTAssertTrue(file.saved.collections.isIdentical(to: saved.collections))
        XCTAssertEqual(file.saved.undecodableCount, 0)
        XCTAssertEqual(file.saved.unreadableCollectionCount, 0)
        XCTAssertEqual(file.saved.indicators.first?.isEnabled, !saved.indicators[0].isEnabled)
        XCTAssertEqual(file.saved.indicators.last, saved.indicators.last)
    }

    /// What uses a collection: each indicator that names it, and each saved entry this build can't read whose JSON
    /// has `$name`, by its name when it has one. A longer name that starts with it isn't a use.
    func testWhatUsesACollection() throws {
        let newer: [String: Any] = ["name": "Newer", "kind": "chain",
                                    "steps": [["predicate": "target_path IN $launch_folders"]]]
        let nameless: [String: Any] = ["kind": "chain", "predicate": "ANY argv IN $launch_folders"]
        let longer: [String: Any] = ["name": "Longer", "kind": "chain", "predicate": "target_path IN $launch_folders2"]
        let user = collectionUser("Runs from a launch folder")
        let data = try JSONSerialization.data(withJSONObject: [
            "entries": [newer, try jsonObject(encoding: user), nameless, longer], "deleted": [],
        ])
        let read = try XCTUnwrap(SavedIndicators(data: data))
        XCTAssertEqual(read.undecodableCount, 3)
        XCTAssertEqual(read.uses(of: "launch_folders"),
                       ["“Runs from a launch folder”", "“Newer”", "an indicator this Mac Monitor can't read"])
        XCTAssertEqual(read.uses(of: "launch_folders2"), ["“Longer”"])
        XCTAssertEqual(read.uses(of: "hosts"), [])
    }

    /// - Parameter body: A collection as saved.
    /// - Returns: Its saved entry.
    private func entry(_ body: [String: Any]) -> [String: Any] {
        ["kind": SavedIndicators.collectionKind, "collection": body]
    }
}
