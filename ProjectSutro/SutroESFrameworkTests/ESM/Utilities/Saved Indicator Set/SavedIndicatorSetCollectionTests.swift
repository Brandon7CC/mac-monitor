//
//  SavedIndicatorSetCollectionTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Changing the Mac's collections
/// Pins setCollections and removeCollection on the Mac's indicator set: what's added, replaced, refused and why, that
/// collections and indicators change together or not at all, that a change identical to the set saves nothing, that
/// the indicators using a collection are checked again when it changes and keep it from being removed, and that
/// loading and Restore Defaults keep the collections.
final class SavedIndicatorSetCollectionTests: XCTestCase {
    /// The test's directory.
    private var directory: URL!
    /// A loaded set in it.
    private var set: SavedIndicatorSet!

    /// A loaded set in a fresh directory for each test.
    ///
    /// - Throws: If the directory can't be created.
    override func setUpWithError() throws {
        try super.setUpWithError()
        directory = try makeIndicatorDirectory()
        set = try makeSavedIndicatorSet(in: directory)
        set.load()
    }

    /// A collection is added, saved and listed, and a set loaded from the file has it. Sent again as it is, it's
    /// answered without a save.
    func testSetCollectionsAddsAndSaves() throws {
        let reply = set.send(IndicatorRequest(.setCollections, collections: [launchFolders()]))
        XCTAssertEqual(reply.status, .ok)
        XCTAssertTrue(reply.changed)
        XCTAssertEqual(reply.collections, [launchFolders()])
        XCTAssertEqual(reply.indicators, Indicator.listedDefaults)
        XCTAssertEqual(try savedCollections(), [launchFolders()])
        let reloaded = try makeSavedIndicatorSet(in: directory)
        XCTAssertEqual(reloaded.send(IndicatorRequest(.list)).collections, [launchFolders()])

        let path = directory.appendingPathComponent(IndicatorFile.layout.fileName).path
        let before = try FileManager.default.attributesOfItem(atPath: path)[.systemFileNumber] as? Int
        let again = set.send(IndicatorRequest(.setCollections, collections: [launchFolders()]))
        XCTAssertEqual(again.status, .ok)
        XCTAssertFalse(again.changed)
        let after = try FileManager.default.attributesOfItem(atPath: path)[.systemFileNumber] as? Int
        XCTAssertEqual(before, after, "A save replaces the file")
    }

    /// A collection with the name of one the set has that differs is refused, naming it, and nothing the request
    /// brings joins: not another collection, not an indicator. An identical one isn't named. Told to replace them,
    /// the request goes through.
    func testADifferentCollectionWithTheSameNameIsRefusedUnlessReplaced() throws {
        let programs = programNames()
        XCTAssertEqual(set.send(IndicatorRequest(.setCollections, collections: [launchFolders(), programs])).status,
                       .ok)
        let before = try XCTUnwrap(indicatorFile(in: directory))
        let changed = launchFolders(entries: [.init(.subpath, "/Library/LaunchDaemons")])
        let hosts = IndicatorCollection(name: "hosts", holds: .hosts, entries: [.init(.suffix, ".example.com")])
        let user = collectionUser("Uses hosts", comparing: "process.executable.path", in: "hosts")
        let one = set.send(IndicatorRequest(.setCollections, indicators: [user],
                                            collections: [changed, programs, hosts]))
        XCTAssertEqual(one.status, .invalid)
        XCTAssertEqual(one.failure, "This Mac already has another collection named $launch_folders. Replace it to "
                       + "use this one.")
        XCTAssertFalse(one.changed)
        XCTAssertEqual(one.collections, [launchFolders(), programs])
        XCTAssertEqual(one.indicators, Indicator.listedDefaults)
        XCTAssertEqual(indicatorFile(in: directory), before)

        let two = set.send(IndicatorRequest(.setCollections, collections: [programNames(["nc"]), changed]))
        XCTAssertEqual(two.failure, "This Mac already has other collections named $launch_folders and $programs. "
                       + "Replace them to use these.")

        let replaced = set.send(IndicatorRequest(.setCollections, indicators: [user],
                                                 collections: [changed, programs, hosts], replacesCollections: true))
        XCTAssertEqual(replaced.status, .ok)
        XCTAssertEqual(replaced.collections, [hosts, changed, programs])
        XCTAssertEqual(replaced.indicators.last, user)
        XCTAssertEqual(try savedCollections(), [hosts, changed, programs])
    }

    /// A collection's indicators can use it and come in the same request. One of them that can't join, or uses a
    /// collection neither the set nor the request has, refuses the whole request. An add of an indicator using an
    /// unknown collection is refused the same way.
    func testIndicatorsComeWithTheirCollectionsOrNotAtAll() throws {
        let user = collectionUser("Runs from a launch folder")
        let unknown = ownIndicator("Unknown", #"es_event_type == "ES_EVENT_TYPE_NOTIFY_NOPE""#)
        let refused = set.send(IndicatorRequest(.setCollections, indicators: [user, unknown],
                                                collections: [launchFolders()]))
        XCTAssertEqual(refused.status, .invalid)
        XCTAssertEqual(refused.failure, IndicatorFileError.unknownEventTypes("Unknown", ["ES_EVENT_TYPE_NOTIFY_NOPE"])
                        .description)
        XCTAssertEqual(refused.collections, [])
        XCTAssertEqual(refused.indicators, Indicator.listedDefaults)

        let elsewhere = collectionUser("Uses hosts", in: "hosts")
        let missing = set.send(IndicatorRequest(.setCollections, indicators: [user, elsewhere],
                                                collections: [launchFolders()]))
        XCTAssertEqual(missing.failure, "“Uses hosts”: There's no collection named $hosts.")
        XCTAssertEqual(missing.collections, [])
        XCTAssertEqual(set.send(IndicatorRequest(.add, indicators: [user])).failure,
                       "“Runs from a launch folder”: There's no collection named $launch_folders.")

        let both = set.send(IndicatorRequest(.setCollections, indicators: [user], collections: [launchFolders()]))
        XCTAssertEqual(both.status, .ok)
        XCTAssertEqual(both.collections, [launchFolders()])
        XCTAssertEqual(both.indicators, Indicator.listedDefaults + [user])
        XCTAssertEqual(both.problems, [])
        XCTAssertEqual(try savedIndicators(in: directory), Indicator.listedDefaults + [user])
        let second = collectionUser("Also runs from one")
        XCTAssertEqual(set.send(IndicatorRequest(.add, indicators: [second])).status, .ok)
    }

    /// The Security Extension checks each collection a request brings: none at all, two with one name, a name or
    /// an entry it can't use, and more than a Mac may have are each refused, with why, and change nothing.
    func testCollectionsAreCheckedOnTheWayIn() throws {
        let cases: [([IndicatorCollection], String)] = [
            ([], "Name the collections to add or replace."),
            ([launchFolders(), launchFolders()], "Two collections are named launch_folders."),
            ([launchFolders("Launch")], "The collection Launch: The collection name 'Launch' must be a lowercase "
                + "letter, then lowercase letters, digits and underscores."),
            ([launchFolders(entries: [.init(.subpath, "/Library/LaunchAgents/")])],
             #"The collection launch_folders: The subpath entry "/Library/LaunchAgents/" must be a folder's whole "#
                + "path, without a slash at its end."),
            ([launchFolders(entries: [])],
             "The collection launch_folders: A collection has 1 to 1,000 entries, not 0."),
        ]
        for (collections, failure) in cases {
            let reply = set.send(IndicatorRequest(.setCollections, collections: collections))
            XCTAssertEqual(reply.status, .invalid, failure)
            XCTAssertEqual(reply.failure, failure)
            XCTAssertEqual(reply.collections, [])
        }

        let most = (0..<IndicatorCollections.maxCount).map { launchFolders("folders_\($0)") }
        XCTAssertEqual(set.send(IndicatorRequest(.setCollections, collections: most)).collections?.count,
                       IndicatorCollections.maxCount)
        let past = set.send(IndicatorRequest(.setCollections, collections: [launchFolders()]))
        XCTAssertEqual(past.status, .invalid)
        XCTAssertEqual(past.failure, "A Mac has 256 collections at most, not 257.")
        XCTAssertEqual(set.send(IndicatorRequest(.setCollections, collections: [launchFolders("folders_0",
            entries: [.init(.subpath, "/Library")])], replacesCollections: true)).status, .ok)
    }

    /// A change to a collection checks every indicator that uses it again: one that would no longer run refuses the
    /// change, and one that still runs lets it through. An indicator that can't run and doesn't use it doesn't stop
    /// the change.
    func testAChangeToACollectionChecksItsUsersAgain() throws {
        let names = collectionUser("Runs a program", comparing: "process.executable.name", in: "programs")
        let broken = collectionUser("Uses a missing one", in: "missing")
        let saved = SavedIndicators(Indicator.listedDefaults + [names, broken],
                                    collections: try IndicatorCollections([programNames()]))
        try writeIndicatorFile(XCTUnwrap(IndicatorFile(saved).encoded()), in: directory)
        let set = try makeSavedIndicatorSet(in: directory)
        set.load()
        XCTAssertEqual(set.send(IndicatorRequest(.list)).problems.map(\.id), [broken.id])

        let paths = IndicatorCollection(name: "programs", entries: [.init(.prefix, "/usr/bin/")])
        let refused = set.send(IndicatorRequest(.setCollections, collections: [paths], replacesCollections: true))
        XCTAssertEqual(refused.status, .invalid)
        XCTAssertEqual(refused.failure, "“Runs a program” can't run in the Security Extension. $programs has "
                       + "prefix entries, which match paths, but process.executable.name isn't a path.")
        XCTAssertEqual(refused.collections, [programNames()])

        let others = set.send(IndicatorRequest(.setCollections, collections: [programNames(["nc"])],
                                               replacesCollections: true))
        XCTAssertEqual(others.status, .ok)
        XCTAssertEqual(others.problems.map(\.id), [broken.id])
        XCTAssertEqual(set.send(IndicatorRequest(.setCollections, collections: [launchFolders()])).status, .ok)

        let missing = IndicatorCollection(name: "missing", entries: [.init(.prefix, "/")])
        let fixed = set.send(IndicatorRequest(.setCollections, collections: [missing]))
        XCTAssertEqual(fixed.status, .ok)
        XCTAssertEqual(fixed.problems, [])
    }

    /// A collection that something uses can't be removed: each indicator that uses it is named, and so is a saved
    /// entry this build can't read whose rule names it. Once nothing does, it's removed and saved. A request that
    /// names no collection, or one the set doesn't have, is refused.
    func testRemovingACollection() throws {
        let newer: [String: Any] = ["name": "Newer", "kind": "chain",
                                    "steps": [["predicate": "target_path IN $launch_folders"]]]
        var saved = try XCTUnwrap(SavedIndicators(object: ["entries": [newer], "deleted": []]))
        saved.collections = try IndicatorCollections([launchFolders(), programNames()])
        let (first, second) = (collectionUser("First"), collectionUser("Second"))
        saved.indicators += [first, second]
        try writeIndicatorFile(XCTUnwrap(IndicatorFile(saved).encoded()), in: directory)
        let set = try makeSavedIndicatorSet(in: directory)
        set.load()

        XCTAssertEqual(set.send(IndicatorRequest(.removeCollection)).failure, "Name the collection to remove.")
        XCTAssertEqual(set.send(IndicatorRequest(.removeCollection, collection: "nope")).failure,
                       "There's no collection named $nope.")
        let used = set.send(IndicatorRequest(.removeCollection, collection: "launch_folders"))
        XCTAssertEqual(used.status, .invalid)
        XCTAssertEqual(used.failure, "“First”, “Second” and “Newer” use $launch_folders, so it can't be "
                       + "removed. Change them first.")
        XCTAssertEqual(set.send(IndicatorRequest(.remove, ids: [first.id, second.id])).status, .ok)
        XCTAssertEqual(set.send(IndicatorRequest(.removeCollection, collection: "launch_folders")).failure,
                       "“Newer” uses $launch_folders, so it can't be removed. Change it first.")

        let removed = set.send(IndicatorRequest(.removeCollection, collection: "programs"))
        XCTAssertEqual(removed.status, .ok)
        XCTAssertTrue(removed.changed)
        XCTAssertEqual(removed.collections, [launchFolders()])
        XCTAssertEqual(try savedCollections(), [launchFolders()])
    }

    /// A saved collection this build can't read is kept and said, and the indicators that use it are listed as
    /// problems. Removing it by name takes it out of the file, and a readable one with its name replaces it, but only
    /// when the request says to.
    func testACollectionThisBuildCantReadIsKeptUntilRemovedOrReplaced() throws {
        let newer: [String: Any] = ["kind": "collection",
                                    "collection": ["name": "newer", "entries": [["kind": "glob", "value": "*"]]]]
        let other: [String: Any] = ["kind": "collection",
                                    "collection": ["name": "other", "entries": [["kind": "glob", "value": "*"]]]]
        let user = collectionUser("Uses newer", in: "newer")
        let entries = try [jsonObject(encoding: user), newer, other]
        let object: [String: Any] = ["version": 1, "saved": ["entries": entries, "deleted": []]]
        try writeIndicatorFile(JSONSerialization.data(withJSONObject: object), in: directory)
        let set = try makeSavedIndicatorSet(in: directory)
        set.load()
        let listed = set.send(IndicatorRequest(.list))
        XCTAssertTrue(listed.notice?.contains("2 saved collections can't be read") == true, listed.notice ?? "None")
        XCTAssertEqual(listed.problems.map(\.id), [user.id])
        XCTAssertEqual(listed.collections, [])

        XCTAssertEqual(set.send(IndicatorRequest(.removeCollection, collection: "other")).status, .ok)
        var text = String(decoding: try XCTUnwrap(indicatorFile(in: directory)), as: UTF8.self)
        XCTAssertFalse(text.contains(#""name":"other""#), text)
        XCTAssertTrue(text.contains(#""name":"newer""#), text)

        let readable = IndicatorCollection(name: "newer", entries: [.init(.prefix, "/")])
        XCTAssertEqual(set.send(IndicatorRequest(.setCollections, collections: [readable])).failure,
                       "This Mac already has another collection named $newer. Replace it to use this one.")
        let replaced = set.send(IndicatorRequest(.setCollections, collections: [readable], replacesCollections: true))
        XCTAssertEqual(replaced.status, .ok)
        XCTAssertEqual(replaced.problems, [])
        text = String(decoding: try XCTUnwrap(indicatorFile(in: directory)), as: UTF8.self)
        XCTAssertFalse(text.contains("glob"), text)
        XCTAssertEqual(try savedCollections(), [readable])
    }

    /// Loading keeps the collections, and an indicator whose uses can't be expanded, such as one that names a
    /// collection the file doesn't have, is listed as a problem and kept: the set isn't reset. Restore Defaults keeps
    /// the collections too.
    func testLoadingAndRestoreDefaultsKeepTheCollections() throws {
        let user = collectionUser("Runs from a launch folder")
        let missing = collectionUser("Uses a missing one", in: "missing")
        let saved = SavedIndicators(Array(Indicator.listedDefaults.dropFirst()) + [user, missing],
                                    collections: try IndicatorCollections([launchFolders()]))
        try writeIndicatorFile(XCTUnwrap(IndicatorFile(saved).encoded()), in: directory)
        let set = try makeSavedIndicatorSet(in: directory)
        set.load()
        let listed = set.send(IndicatorRequest(.list))
        XCTAssertEqual(listed.indicators, saved.indicators)
        XCTAssertEqual(listed.collections, [launchFolders()])
        XCTAssertEqual(listed.problems, [IndicatorReply.Problem(id: missing.id,
                                                                reason: "There's no collection named $missing.")])
        XCTAssertEqual(names(in: directory), [IndicatorFile.layout.fileName])

        let reset = set.send(IndicatorRequest(.reset))
        XCTAssertEqual(reset.status, .ok)
        XCTAssertEqual(reset.indicators, Indicator.listedDefaults)
        XCTAssertEqual(reset.collections, [launchFolders()])
        XCTAssertEqual(try savedCollections(), [launchFolders()])
    }

    /// A caller that may only read is refused both changes, and nothing changes.
    func testCallersThatMayOnlyReadCantChangeCollections() throws {
        for request in [IndicatorRequest(.setCollections, collections: [launchFolders()]),
                        IndicatorRequest(.removeCollection, collection: "launch_folders")] {
            let reply = set.send(request, access: .read)
            XCTAssertEqual(reply.status, .refused, request.operation.rawValue)
            XCTAssertEqual(reply.collections, [])
        }
        XCTAssertEqual(try savedCollections(), [])
    }

    /// Mac Monitor's engine sends both changes as requests, and gets the collections back in each reply. A refusal is
    /// its failure. A Security Extension older than 3.4, which doesn't know either change, answers it unsupported,
    /// with no collections, and Mac Monitor shows what it said.
    func testCollectionChangesThroughMacMonitorsEngine() throws {
        let engine = IndicatorEngine(defaults: makeDefaults(), transport: transport(to: set))
        let added = try XCTUnwrap(send(IndicatorRequest(.setCollections, indicators: [collectionUser("Launched")],
                                                        collections: [launchFolders()]), through: engine))
        XCTAssertEqual(added.collections, [launchFolders()])
        XCTAssertEqual(engine.indicators.last?.name, "Launched")
        XCTAssertNil(engine.failure)
        let used = send(IndicatorRequest(.removeCollection, collection: "launch_folders"), through: engine)
        XCTAssertEqual(used?.status, .invalid)
        XCTAssertEqual(engine.failure, "“Launched” uses $launch_folders, so it can't be removed. Change it first.")

        let older = ServiceHoldingChanges(answering: .unsupported, engine: nil, baseline: Indicator.listedDefaults)
        let connection = NSXPCConnection(listenerEndpoint: older.endpoint)
        connection.remoteObjectInterface = NSXPCInterface(with: StreamProtocol.self)
        connection.activate()
        addTeardownBlock { connection.invalidate() }
        let proxy = try XCTUnwrap(connection.remoteObjectProxy as? StreamProtocol)
        let olderEngine = IndicatorEngine(defaults: makeDefaults()) { request, reply in
            proxy.indicators(request) { data in DispatchQueue.main.async { reply(data) } }
        }
        let refused = try XCTUnwrap(send(IndicatorRequest(.setCollections, collections: [launchFolders()]),
                                         through: olderEngine))
        XCTAssertEqual(refused.status, .unsupported)
        XCTAssertNil(refused.collections)
        XCTAssertNotNil(olderEngine.failure)
        XCTAssertEqual(older.heldChanges, [.setCollections])
    }

    /// - Returns: The collections the saved file holds, in name order.
    /// - Throws: A failure when there's no file, or it doesn't decode.
    private func savedCollections() throws -> [IndicatorCollection] {
        try IndicatorFile.decode(XCTUnwrap(indicatorFile(in: directory), "No saved file")).saved.collections.all
    }
}
