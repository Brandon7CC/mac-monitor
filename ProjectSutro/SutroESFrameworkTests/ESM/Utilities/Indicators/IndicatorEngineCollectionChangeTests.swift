//
//  IndicatorEngineCollectionChangeTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Changing the Mac's collections from Mac Monitor
/// Pins how Mac Monitor changes the Mac's collections through the Security Extension: a sheet's save adds, edits or
/// renames one, an import sends its collections with its indicators in one change, and a Security Extension older than
/// 3.4, which can't keep them, is told nothing and Mac Monitor says why.
final class IndicatorEngineCollectionChangeTests: XCTestCase {
    /// Run a change and wait for its completion.
    ///
    /// - Parameter change: Starts the change, calling its argument when it completes.
    /// - Returns: The reply the change completed with, or `nil` when there was none or nothing was sent.
    private func completed(_ change: (@escaping (IndicatorReply?) -> Void) -> Void) -> IndicatorReply? {
        let done = expectation(description: "Completed")
        var reply: IndicatorReply?
        change {
            reply = $0
            done.fulfill()
        }
        wait(for: [done], timeout: 10)
        return reply
    }

    /// An engine on a loaded set, after its first list.
    ///
    /// - Returns: The engine.
    /// - Throws: When the set can't be made.
    private func listedEngine() throws -> IndicatorEngine {
        let set = try makeSavedIndicatorSet()
        set.load()
        let engine = IndicatorEngine(defaults: makeDefaults(), transport: transport(to: set))
        XCTAssertEqual(send(IndicatorRequest(.list), through: engine)?.status, .ok)
        return engine
    }

    /// A new collection is added, and one of the name of another is refused. One edited under its name replaces the
    /// Mac's. One renamed takes its new name and the old one goes, unless an indicator uses it: then nothing is
    /// sent, as the sheet doesn't offer it, and removing it is refused by the Security Extension, which lists its
    /// users.
    func testASheetAddsEditsAndRenamesACollection() throws {
        let engine = try listedEngine()
        let folders = launchFolders()
        XCTAssertEqual(completed { engine.change(folders, from: nil, completion: $0) }?.status, .ok)
        XCTAssertEqual(engine.collections.all, [folders])

        let narrower = launchFolders(entries: [.init(.subpath, "/Library/LaunchDaemons")])
        XCTAssertNotEqual(completed { engine.change(narrower, from: nil, completion: $0) }?.status, .ok)
        XCTAssertEqual(engine.failure, """
            This Mac already has another collection named $launch_folders. Replace it to use this one.
            """)
        XCTAssertEqual(completed { engine.change(narrower, from: folders, completion: $0) }?.status, .ok)
        XCTAssertNil(engine.failure)
        XCTAssertEqual(engine.collections.all, [narrower])

        let renamed = launchFolders("agent_folders", entries: narrower.entries)
        XCTAssertEqual(completed { engine.change(renamed, from: narrower, completion: $0) }?.status, .ok)
        XCTAssertEqual(engine.collections.names, ["agent_folders"])

        let user = collectionUser("Uses", in: "agent_folders")
        XCTAssertEqual(completed { engine.add([user], completion: $0) }?.status, .ok)
        XCTAssertEqual(engine.indicatorSet.users(of: "agent_folders").map(\.name), ["Uses"])
        XCTAssertEqual(engine.indicatorSet.useCounts, ["agent_folders": 1])
        XCTAssertNil(completed { engine.change(launchFolders("x"), from: renamed, completion: $0) })
        XCTAssertEqual(engine.failure, "“Uses” uses $agent_folders, so it can't be renamed. Change it first.")
        XCTAssertEqual(engine.collections.names, ["agent_folders"], "Nothing was sent")

        XCTAssertNotEqual(completed { engine.removeCollection(named: "agent_folders", completion: $0) }?.status, .ok)
        XCTAssertEqual(engine.failure, "“Uses” uses $agent_folders, so it can't be removed. Change it first.")
        XCTAssertEqual(completed { engine.remove([user.id], completion: $0) }?.status, .ok)
        XCTAssertEqual(completed { engine.removeCollection(named: "agent_folders", completion: $0) }?.status, .ok)
        XCTAssertTrue(engine.collections.isEmpty)
    }

    /// A file's collections go with its indicators in one change, so an indicator that uses one it brings joins.
    /// One that differs from the Mac's is refused until the import says to replace it. A file without collections
    /// is an add, which every Security Extension takes.
    func testAnImportSendsItsCollectionsWithItsIndicators() throws {
        let engine = try listedEngine()
        let user = collectionUser("Uses")
        let file = IndicatorExchange.Contents(indicators: [user],
                                              collections: try IndicatorCollections([launchFolders()]))
        XCTAssertNil(engine.refusal(importing: file))
        XCTAssertEqual(file.collectionChanges(to: engine.collections).added, ["launch_folders"])
        XCTAssertEqual(completed { engine.importContents(file, replacing: false, completion: $0) }?.status, .ok)
        XCTAssertEqual(engine.indicators.last?.name, "Uses")
        XCTAssertEqual(engine.collections.names, ["launch_folders"])
        XCTAssertTrue(file.collectionChanges(to: engine.collections) == ([], []), "The same again changes nothing")

        let differs = launchFolders(entries: [.init(.subpath, "/Library/LaunchDaemons")])
        let newer = IndicatorExchange.Contents(indicators: [user], collections: try IndicatorCollections([differs]))
        XCTAssertEqual(newer.collectionChanges(to: engine.collections).replaced, ["launch_folders"])
        XCTAssertNotEqual(completed { engine.importContents(newer, replacing: false, completion: $0) }?.status, .ok)
        XCTAssertEqual(engine.collections["launch_folders"], launchFolders())
        XCTAssertEqual(completed { engine.importContents(newer, replacing: true, completion: $0) }?.status, .ok)
        XCTAssertEqual(engine.collections["launch_folders"], differs)

        let plain = ownIndicator("Plain", CompiledIndicatorsTests.everyExec)
        let reply = completed { engine.importContents(.init(indicators: [plain]), replacing: false, completion: $0) }
        XCTAssertEqual(reply?.status, .ok)
        XCTAssertEqual(engine.indicators.last?.name, "Plain")
    }

    /// Until the Security Extension answers, Mac Monitor goes by its own release. One older than 3.4 says which
    /// release it runs, so a threshold, a collection change and an import that needs either are refused in Mac
    /// Monitor, saying why, and nothing is sent.
    func testAnOlderSecurityExtensionIsToldNothingItCantKeep() throws {
        var sent: [IndicatorRequest.Operation] = []
        let older: IndicatorEngine.Transport = { data, reply in
            sent += [try! IndicatorRequest.decode(data).operation]
            var answer = IndicatorReply(status: .ok, indicators: Indicator.defaults, baseline: Indicator.defaults)
            answer.engine = nil
            DispatchQueue.main.async { reply(answer.encoded()) }
        }
        let engine = IndicatorEngine(defaults: makeDefaults(), transport: older)
        XCTAssertNil(engine.sensorRelease)
        XCTAssertTrue(engine.runsCollections)
        XCTAssertTrue(engine.runs(.threshold))

        XCTAssertEqual(send(IndicatorRequest(.list), through: engine)?.status, .ok)
        XCTAssertEqual(engine.sensorRelease, ReleaseVersion(3, 2, 0))
        XCTAssertFalse(engine.runsCollections)
        XCTAssertTrue(engine.runs(.sequence))
        XCTAssertFalse(engine.runs(.threshold))
        XCTAssertNil(completed { engine.setCollections([launchFolders()], completion: $0) })
        XCTAssertNil(completed { engine.removeCollection(named: "launch_folders", completion: $0) })
        XCTAssertEqual(engine.failure, """
            The Security Extension is older than 3.4, so it can't run collections. Update the Security Extension to \
            use them.
            """)
        XCTAssertEqual(sent, [.list])

        let file = IndicatorExchange.Contents(indicators: [collectionUser("Uses")])
        XCTAssertEqual(engine.refusal(importing: file), """
            The Security Extension is older than 3.4, so it can't run the file's collections. Update the Security \
            Extension to import it.
            """)
        XCTAssertNil(engine.refusal(importing: .init(indicators: [ownIndicator("Plain", "TRUEPREDICATE")])))
    }
}
