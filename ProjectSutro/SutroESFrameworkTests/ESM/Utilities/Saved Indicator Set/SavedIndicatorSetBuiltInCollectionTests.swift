//
//  SavedIndicatorSetBuiltInCollectionTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/16/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - The pack's collections on the Mac's indicator set
/// Pins how the Mac's set treats the collections its pack carries: they're built in, listed apart from the Mac's own,
/// never counted toward its limit, never exported as its own, named by the indicators that use them, and given up to a
/// collection of the Mac's with the same name.
final class SavedIndicatorSetBuiltInCollectionTests: XCTestCase {
    /// A loaded set whose pack carries `launch_folders` and an indicator that uses it.
    private var set: SavedIndicatorSet!
    /// The pack.
    private var pack: IndicatorPack!
    /// The set's directory.
    private var directory: URL!

    /// A loaded set in a fresh directory for each test.
    ///
    /// - Throws: If the directory can't be created.
    override func setUpWithError() throws {
        try super.setUpWithError()
        pack = try IndicatorPackCollectionTests.pack()
        directory = try makeIndicatorDirectory()
        set = SavedIndicatorSet(directory: directory, owner: getuid(),
                                linked: IndicatorBaseline(installed: pack, source: .linked))
        set.load()
    }

    /// The pack's indicator, as a reply lists it.
    ///
    /// - Parameter reply: The reply.
    /// - Returns: The indicator.
    /// - Throws: If the reply doesn't list it.
    private func listed(_ reply: IndicatorReply) throws -> Indicator {
        try XCTUnwrap(reply.indicators.first { $0.id == pack.indicators[0].id })
    }

    /// The set lists the pack's collection as built in and none as the Mac's own, runs the indicator as the form, and
    /// has the form as the baseline an edit is compared with.
    func testThePacksCollectionIsBuiltIn() throws {
        let reply = set.send(IndicatorRequest(.list))
        XCTAssertEqual(reply.status, .ok)
        XCTAssertEqual(reply.builtInCollections?.map(\.name), ["launch_folders"])
        XCTAssertEqual(reply.collections, [])
        XCTAssertEqual(try listed(reply).rule, .event(IndicatorPackCollectionTests.form))
        XCTAssertEqual(reply.baseline?.first?.rule, .event(IndicatorPackCollectionTests.form))
        XCTAssertTrue(reply.problems.isEmpty)
        XCTAssertEqual(IndicatorSet(reply).available.names, ["launch_folders"])
        XCTAssertEqual(IndicatorSet(reply).conflicts, [])
    }

    /// A set whose pack carries no collection lists none, and reads as a Security Extension that has none.
    func testAPackWithoutCollectionsListsNone() throws {
        let plain = try makeExpandedIndicatorSet()
        plain.load()
        XCTAssertNil(plain.send(IndicatorRequest(.list)).builtInCollections)
    }

    /// The pack's collections aren't counted toward the Mac's own limit, so a Mac can hold every collection it may.
    func testThePacksCollectionsDontCountTowardTheLimit() throws {
        let own = (0..<IndicatorCollections.maxCount).map { index in
            IndicatorCollection(name: "mine_\(index)", holds: .hosts, entries: [.init(.suffix, ".example.com")])
        }
        let reply = set.send(IndicatorRequest(.setCollections, collections: own))
        XCTAssertEqual(reply.status, .ok, reply.failure ?? "")
        XCTAssertEqual(reply.collections?.count, IndicatorCollections.maxCount)
        XCTAssertEqual(reply.builtInCollections?.map(\.name), ["launch_folders"])
        XCTAssertEqual(try listed(reply).rule, .event(IndicatorPackCollectionTests.form))
    }

    /// A collection of the Mac's with the pack's name stays, and the pack's indicator runs as its expanded predicate
    /// without being edited. Removing the Mac's takes the form back.
    func testAMacCollectionWithTheSameNameWins() throws {
        let mine = IndicatorCollection(name: "launch_folders", holds: .paths, entries: [.init(.subpath, "/tmp")])
        let reply = set.send(IndicatorRequest(.setCollections, collections: [mine]))
        XCTAssertEqual(reply.status, .ok, reply.failure ?? "")
        XCTAssertEqual(reply.collections, [mine])
        XCTAssertEqual(try listed(reply).rule, .event(try IndicatorPackCollectionTests.expanded))
        XCTAssertEqual(reply.baseline?.first?.rule, .event(try IndicatorPackCollectionTests.expanded))
        XCTAssertTrue(try listed(reply).sameIndicator(as: pack.indicators[0]))
        XCTAssertEqual(IndicatorSet(reply).conflicts, ["launch_folders"])
        XCTAssertEqual(IndicatorSet(reply).available["launch_folders"], mine)

        let removed = set.send(IndicatorRequest(.removeCollection, collection: "launch_folders"))
        XCTAssertEqual(removed.status, .ok, removed.failure ?? "")
        XCTAssertEqual(try listed(removed).rule, .event(IndicatorPackCollectionTests.form))
        XCTAssertEqual(IndicatorSet(removed).conflicts, [])
    }

    /// An indicator of someone's own can use the pack's collection, and still loads from the file the set saved.
    func testAnIndicatorOfOnesOwnCanUseThePacksCollection() throws {
        let own = collectionUser("Mine", comparing: "process.executable.path")
        let reply = set.send(IndicatorRequest(.add, indicators: [own]))
        XCTAssertEqual(reply.status, .ok, reply.failure ?? "")
        XCTAssertTrue(reply.indicators.contains { $0.id == own.id })
        XCTAssertTrue(reply.problems.isEmpty)
        let reloaded = SavedIndicatorSet(directory: directory, owner: getuid(),
                                         linked: IndicatorBaseline(installed: pack, source: .linked))
        reloaded.load()
        let again = reloaded.send(IndicatorRequest(.list))
        XCTAssertTrue(again.indicators.contains { $0.id == own.id })
        XCTAssertTrue(again.problems.isEmpty)
    }

    /// The set an app sends back as it got it, which has no `expandedRule` since that's never encoded, is no change.
    func testSendingBackTheSetAsListedChangesNothing() throws {
        let reply = set.send(IndicatorRequest(.list))
        let decoded = try JSONDecoder().decode([Indicator].self, from: JSONEncoder().encode(reply.indicators))
        XCTAssertNil(decoded.first?.expandedRule)
        let again = set.send(IndicatorRequest(.replace, indicators: decoded))
        XCTAssertEqual(again.status, .ok, again.failure ?? "")
        XCTAssertFalse(again.changed)
        XCTAssertEqual(try listed(again).rule, .event(IndicatorPackCollectionTests.form))
    }

    /// An edit to a pack indicator that keeps the pack's collection is saved in full and keeps working, and a pack
    /// that no longer carries the collection isn't asked about here: the edit names it as the Mac wrote it.
    func testAnEditedPackIndicatorKeepsUsingTheCollection() throws {
        var edited = try listed(set.send(IndicatorRequest(.list)))
        edited.rule = .event(IndicatorPackCollectionTests.form + " AND process.executable.path != nil")
        edited.expandedRule = nil
        let reply = set.send(IndicatorRequest(.update, indicators: [edited], fields: [.predicate]))
        XCTAssertEqual(reply.status, .ok, reply.failure ?? "")
        XCTAssertTrue(reply.changed)
        XCTAssertEqual(try listed(reply).rule, edited.rule)
        XCTAssertFalse(try listed(reply).sameIndicator(as: pack.indicators[0]))
        XCTAssertTrue(reply.problems.isEmpty)
        let reloaded = SavedIndicatorSet(directory: directory, owner: getuid(),
                                         linked: IndicatorBaseline(installed: pack, source: .linked))
        reloaded.load()
        XCTAssertEqual(try listed(reloaded.send(IndicatorRequest(.list))).rule, edited.rule)
    }

    /// An export expands what names a collection of the pack's, so the file stands alone, and lists only the Mac's own
    /// collections that its indicators use.
    func testExportExpandsThePacksCollections() throws {
        let mine = launchFolders("mine")
        let user = collectionUser("Mine", comparing: "process.executable.path", in: "mine")
        let reply = set.send(IndicatorRequest(.setCollections, indicators: [user], collections: [mine]))
        XCTAssertEqual(reply.status, .ok, reply.failure ?? "")
        let (written, collections) = IndicatorSet(reply).exported(reply.indicators)
        XCTAssertEqual(collections, [mine])
        XCTAssertEqual(written.first { $0.id == pack.indicators[0].id }?.rule,
                       .event(try IndicatorPackCollectionTests.expanded))
        XCTAssertTrue(written.allSatisfy { !$0.rule.collectionNames.contains("launch_folders") })
        XCTAssertEqual(written.first { $0.id == user.id }?.rule.collectionNames, ["mine"])
    }

    /// A saved collection the Security Extension can't read, with the pack's collection's name, counts as the Mac's:
    /// the pack's is left out and its indicator runs as its expanded predicate, and removing it by name brings the form
    /// back.
    func testAnUnreadableCollectionWithThePacksNameIsAConflict() throws {
        let kept: [[String: Any]] = [
            ["kind": "collection",
             "collection": ["name": "launch_folders", "entries": [["kind": "glob", "value": "*"]]]],
        ]
        let object: [String: Any] = ["version": 1, "saved": ["entries": kept, "deleted": []]]
        try writeIndicatorFile(JSONSerialization.data(withJSONObject: object), in: directory)
        set = SavedIndicatorSet(directory: directory, owner: getuid(),
                                linked: IndicatorBaseline(installed: pack, source: .linked))
        set.load()
        let reply = set.send(IndicatorRequest(.list))
        XCTAssertEqual(reply.unreadableCollections, ["launch_folders"])
        XCTAssertEqual(reply.builtInCollections?.map(\.name), ["launch_folders"])
        XCTAssertEqual(reply.collections, [])
        XCTAssertEqual(try listed(reply).rule, .event(try IndicatorPackCollectionTests.expanded))
        XCTAssertTrue(try listed(reply).sameIndicator(as: pack.indicators[0]))
        XCTAssertEqual(reply.baseline?.first?.rule, .event(try IndicatorPackCollectionTests.expanded))
        XCTAssertTrue(reply.problems.isEmpty)
        let seen = IndicatorSet(reply)
        XCTAssertEqual(seen.conflicts, ["launch_folders"])
        XCTAssertNil(seen.available["launch_folders"], "Nothing the Mac can use has the name")

        let removed = set.send(IndicatorRequest(.removeCollection, collection: "launch_folders"))
        XCTAssertEqual(removed.status, .ok, removed.failure ?? "")
        XCTAssertNil(removed.unreadableCollections)
        XCTAssertEqual(try listed(removed).rule, .event(IndicatorPackCollectionTests.form))
        XCTAssertEqual(IndicatorSet(removed).conflicts, [])
    }

    /// A reply from a Security Extension older than 3.4 has no `builtInCollections` key, and reads as a Mac with none:
    /// its predicates name only the Mac's own collections.
    func testAReplyWithoutTheKeyReadsAsNone() throws {
        let reply = set.send(IndicatorRequest(.list))
        XCTAssertEqual(reply.builtInCollections?.map(\.name), ["launch_folders"])
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: reply.encoded()) as? [String: Any])
        XCTAssertNotNil(object.removeValue(forKey: "builtInCollections"))
        let old = try XCTUnwrap(IndicatorReply.decode(JSONSerialization.data(withJSONObject: object)))
        XCTAssertEqual(old.status, .ok)
        XCTAssertNil(old.builtInCollections)
        XCTAssertTrue(IndicatorSet(old).builtIn.isEmpty)
        XCTAssertEqual(IndicatorSet(old).available.names, [])
        XCTAssertEqual(IndicatorSet(old).conflicts, [])
    }

    /// An export on a Mac where a collection of its own has the pack's collection's name leaves `$name` as written,
    /// since the Mac's collection is the one named, and lists it with the file.
    func testExportLeavesANameTheMacsCollectionShadows() throws {
        let mine = launchFolders(entries: [.init(.subpath, "/tmp")])
        let user = collectionUser("Mine")
        let reply = set.send(IndicatorRequest(.setCollections, indicators: [user], collections: [mine]))
        XCTAssertEqual(reply.status, .ok, reply.failure ?? "")
        let seen = IndicatorSet(reply)
        XCTAssertEqual(seen.conflicts, ["launch_folders"])
        let (written, collections) = seen.exported(reply.indicators)
        XCTAssertEqual(written, reply.indicators, "Nothing is expanded: every name is the Mac's")
        XCTAssertEqual(written.first { $0.id == user.id }?.rule.collectionNames, ["launch_folders"])
        XCTAssertEqual(collections, [mine])
    }
}
