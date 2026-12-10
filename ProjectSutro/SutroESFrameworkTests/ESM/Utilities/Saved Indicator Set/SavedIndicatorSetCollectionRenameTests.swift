//
//  SavedIndicatorSetCollectionRenameTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Renaming a collection, and those it can't read
/// Pins a rename as one change: a setCollections that names the collection it was (``IndicatorRequest/collection``)
/// adds it under its new name and removes the old one in the same save, or changes nothing. And pins that each reply
/// names the saved collections this build can't read, so a caller can offer to replace or remove them.
final class SavedIndicatorSetCollectionRenameTests: XCTestCase {
    /// The test's directory.
    private var directory: URL!
    /// A loaded set in it, with `$launch_folders` and `$programs`.
    private var set: SavedIndicatorSet!

    /// A loaded set in a fresh directory for each test, with two collections.
    ///
    /// - Throws: If the directory can't be created.
    override func setUpWithError() throws {
        try super.setUpWithError()
        directory = try makeIndicatorDirectory()
        set = try makeSavedIndicatorSet(in: directory)
        set.load()
        XCTAssertEqual(set.send(IndicatorRequest(.setCollections, collections: [launchFolders(), programNames()]))
            .status, .ok)
    }

    /// A rename takes the new name and drops the old one in one save, and a set loaded from the file has only the
    /// new one. Renamed to its own name, it's an edit.
    func testARenameIsOneChange() throws {
        let renamed = launchFolders("agent_folders")
        let reply = set.send(IndicatorRequest(.setCollections, collections: [renamed], collection: "launch_folders"))
        XCTAssertEqual(reply.status, .ok, reply.failure ?? "")
        XCTAssertTrue(reply.changed)
        XCTAssertEqual(reply.collections?.map(\.name), ["agent_folders", "programs"])
        let reloaded = try makeSavedIndicatorSet(in: directory)
        XCTAssertEqual(reloaded.send(IndicatorRequest(.list)).collections?.map(\.name), ["agent_folders", "programs"])

        let narrower = launchFolders("agent_folders", entries: [.init(.subpath, "/Library/LaunchDaemons")])
        let edited = set.send(IndicatorRequest(.setCollections, collections: [narrower], collection: "agent_folders"))
        XCTAssertEqual(edited.status, .ok, edited.failure ?? "")
        XCTAssertEqual(edited.collections?.first, narrower)
    }

    /// A rename of a collection something uses, an indicator or a saved entry this build can't read, is refused,
    /// naming each, and nothing changes: the new name isn't added. So is one to a name another collection has, one
    /// from a name no collection has, and one that brings more than one collection.
    func testARenameThatCantBeMadeChangesNothing() throws {
        let newer: [String: Any] = ["name": "Newer", "kind": "chain",
                                    "steps": [["predicate": "target_path IN $launch_folders"]]]
        var saved = try XCTUnwrap(SavedIndicators(object: ["entries": [newer], "deleted": []]))
        saved.collections = try IndicatorCollections([launchFolders(), programNames()])
        saved.indicators.append(collectionUser("First"))
        try writeIndicatorFile(XCTUnwrap(IndicatorFile(saved).encoded()), in: directory)
        set = try makeSavedIndicatorSet(in: directory)
        set.load()
        let before = try XCTUnwrap(indicatorFile(in: directory))

        let renamed = launchFolders("agent_folders")
        let used = set.send(IndicatorRequest(.setCollections, collections: [renamed], collection: "launch_folders"))
        XCTAssertEqual(used.status, .invalid)
        XCTAssertEqual(used.failure, "“First” and “Newer” use $launch_folders, so it can't be renamed. Change them "
                       + "first.")
        XCTAssertEqual(used.collections?.map(\.name), ["launch_folders", "programs"])

        let taken = set.send(IndicatorRequest(.setCollections, collections: [launchFolders("programs")],
                                              collection: "launch_folders"))
        XCTAssertEqual(taken.status, .invalid)
        let missing = set.send(IndicatorRequest(.setCollections, collections: [renamed], collection: "nope"))
        XCTAssertEqual(missing.failure, "There's no collection named $nope.")
        let two = set.send(IndicatorRequest(.setCollections, collections: [renamed, programNames(["nc"])],
                                            collection: "programs"))
        XCTAssertEqual(two.failure, "Rename one collection at a time.")
        XCTAssertEqual(indicatorFile(in: directory), before)
    }

    /// Each reply names the saved collections this build can't read, in name order, and a rename or a replace by
    /// name takes one out of the list. One that says no name isn't listed.
    func testTheReplyNamesCollectionsItCantRead() throws {
        let kept: [[String: Any]] = [
            ["kind": "collection", "collection": ["name": "other", "entries": [["kind": "glob", "value": "*"]]]],
            ["kind": "collection", "collection": ["name": "newer", "entries": [["kind": "glob", "value": "*"]]]],
            ["kind": "collection", "collection": "nameless"],
        ]
        let object: [String: Any] = ["version": 1, "saved": ["entries": kept, "deleted": []]]
        try writeIndicatorFile(JSONSerialization.data(withJSONObject: object), in: directory)
        set = try makeSavedIndicatorSet(in: directory)
        set.load()
        XCTAssertEqual(set.send(IndicatorRequest(.list)).unreadableCollections, ["newer", "other"])

        let readable = IndicatorCollection(name: "newest", entries: [.init(.prefix, "/")])
        let renamed = set.send(IndicatorRequest(.setCollections, collections: [readable], collection: "newer"))
        XCTAssertEqual(renamed.status, .ok, renamed.failure ?? "")
        XCTAssertEqual(renamed.unreadableCollections, ["other"])
        XCTAssertEqual(renamed.collections?.map(\.name), ["newest"])

        let engine = IndicatorEngine(defaults: makeDefaults(), transport: transport(to: set))
        XCTAssertEqual(send(IndicatorRequest(.list), through: engine)?.status, .ok)
        XCTAssertEqual(engine.unreadableCollections, ["other"])
        let file = IndicatorExchange.Contents(indicators: [], collections: try IndicatorCollections([
            IndicatorCollection(name: "other", entries: [.init(.literal, "x")]),
        ]))
        XCTAssertEqual(file.collectionChanges(to: engine.collections, unreadable: engine.unreadableCollections)
            .replaced, ["other"])
        XCTAssertEqual(file.replacementQuestion(for: engine.collections, unreadable: engine.unreadableCollections)?
            .title, "Replace the collection $other?")
        XCTAssertEqual(file.outcome(into: engine.indicatorSet, unreadable: engine.unreadableCollections)
            .collectionsReplaced, ["other"])

        let removed = set.send(IndicatorRequest(.removeCollection, collection: "other"))
        XCTAssertNil(removed.unreadableCollections)
    }

    /// Mac Monitor's engine renames a collection with one request, so a Security Extension that refuses the new
    /// name leaves the old one as it was.
    func testTheEngineRenamesWithOneRequest() throws {
        var sent: [IndicatorRequest] = []
        let forward = transport(to: set)
        let engine = IndicatorEngine(defaults: makeDefaults()) { data, reply in
            sent.append(try! IndicatorRequest.decode(data))
            forward(data, reply)
        }
        XCTAssertEqual(send(IndicatorRequest(.list), through: engine)?.status, .ok)
        sent = []
        let done = expectation(description: "Renamed")
        var reply: IndicatorReply?
        engine.change(launchFolders("agent_folders"), from: launchFolders()) {
            reply = $0
            done.fulfill()
        }
        wait(for: [done], timeout: 10)
        XCTAssertEqual(reply?.status, .ok)
        XCTAssertEqual(sent.map(\.operation), [.setCollections])
        XCTAssertEqual(sent.first?.collection, "launch_folders")
        XCTAssertEqual(engine.collections.names, ["agent_folders", "programs"])
    }
}
