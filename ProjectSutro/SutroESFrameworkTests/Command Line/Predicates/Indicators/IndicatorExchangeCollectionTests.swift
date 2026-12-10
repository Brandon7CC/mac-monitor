//
//  IndicatorExchangeCollectionTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Files that carry collections
/// Pins a shared file's collections: Export carries the ones its indicators use, as version 3, and writes a file
/// without any byte for byte as before. Import reads them as the Security Extension checks them, says what they add
/// and replace on this Mac, and says what an older Security Extension can't run.
final class IndicatorExchangeCollectionTests: XCTestCase {
    /// - Parameter text: A file's text.
    /// - Returns: Why it can't be imported, or `nil` when it can.
    private func refusal(_ text: String) -> String? {
        do {
            _ = try IndicatorExchange.contents(from: Data(text.utf8))
            return nil
        } catch {
            return (error as? IndicatorExchange.ImportError)?.message ?? "\(error)"
        }
    }

    /// A file carries the collections its indicators use, in name order, as version 3, and reads back as it was
    /// written, though not as indicators alone, which would lose them. One with none is what Export wrote before,
    /// with no `collections` key.
    func testAFileCarriesTheCollectionsItsIndicatorsUse() throws {
        let mac = try IndicatorCollections([launchFolders(), programNames(), launchFolders("unused")])
        let indicators = [collectionUser("Programs", comparing: "target.executable.name", in: "programs"),
                          collectionUser("Launched"), ownIndicator("Plain", CompiledIndicatorsTests.everyExec)]
        let used = mac.used(by: indicators)
        XCTAssertEqual(used.map(\.name), ["launch_folders", "programs"])

        let data = try IndicatorExchange.data(of: indicators, collections: used.reversed())
        let file = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(file["version"] as? Int, 3)
        XCTAssertEqual((file["collections"] as? [[String: Any]])?.compactMap { $0["name"] as? String },
                       ["launch_folders", "programs"])
        let read = try IndicatorExchange.contents(from: data)
        XCTAssertEqual(read.indicators, indicators)
        XCTAssertEqual(read.collections.all, used)
        XCTAssertThrowsError(try IndicatorExchange.indicators(from: data), "Its indicators alone would lose them") {
            XCTAssertEqual(($0 as? IndicatorExchange.ImportError)?.message, "The file carries collections, which "
                           + "its indicators alone leave out. Import it with 'macmonitor indicators import' or in "
                           + "Settings > Indicators.")
        }

        let plain = [indicators[2]]
        let without = try IndicatorExchange.data(of: plain, collections: mac.used(by: plain))
        XCTAssertEqual(without, try IndicatorExchange.data(of: plain))
        XCTAssertFalse(String(decoding: without, as: UTF8.self).contains("collections"))
        XCTAssertEqual(try IndicatorExchange.contents(from: without), .init(indicators: plain))
    }

    /// A file of collections alone imports, though it has no indicators to list. Collections are checked as the
    /// Security Extension checks them, and one that doesn't read says it's a collection.
    func testAFilesCollectionsAreCheckedAsTheSecurityExtensionChecksThem() throws {
        let only = try IndicatorExchange.data(of: [], collections: [launchFolders()])
        XCTAssertEqual(try IndicatorExchange.contents(from: only).collections.all, [launchFolders()])
        XCTAssertEqual(try IndicatorExchange.contents(from: only).indicators, [])

        let header = #"{"format": "com.swiftlydetecting.indicators", "version": 3, "indicators": [], "collections": "#
        let folders = #"{"name": "launch_folders", "entries": [{"kind": "subpath", "value": "/Library"}]}"#
        XCTAssertNil(refusal(header + "[\(folders)]}"))
        XCTAssertEqual(refusal(header + "[]}"), "The file has no indicators.")
        XCTAssertEqual(refusal(header + "[\(folders), \(folders)]}"), "Two collections are named launch_folders.")
        XCTAssertEqual(refusal(header + #"[{"name": "Folders", "entries": [{"kind": "literal", "value": "x"}]}]}"#),
                       "The collection Folders: The collection name 'Folders' must be a lowercase letter, then "
                        + "lowercase letters, digits and underscores.")
        XCTAssertEqual(refusal(header + #"[{"entries": []}]}"#), "A collection in the file has no name.")
        XCTAssertEqual(refusal(header + #"[{"name": "x", "entries": [{"kind": "glob", "value": "x"}]}]}"#)?
            .hasPrefix("A collection in the file can't be read"), true)
        XCTAssertEqual(refusal(#"{"format": "com.swiftlydetecting.indicators", "version": 4, "indicators": []}"#),
                       "The file is from a newer Mac Monitor. Update to import it.")
    }

    /// An import says which collections it adds and which it replaces, each in name order. One the Mac has as it is
    /// is neither.
    func testAnImportSaysWhatItAddsAndReplaces() throws {
        let mac = try IndicatorCollections([launchFolders(), programNames()])
        let file = IndicatorExchange.Contents(indicators: [], collections: try IndicatorCollections([
            launchFolders("agent_folders"), programNames(["curl"]), launchFolders(),
        ]))
        let changes = file.collectionChanges(to: mac)
        XCTAssertEqual(changes.added, ["agent_folders"])
        XCTAssertEqual(changes.replaced, ["programs"])
        XCTAssertTrue(IndicatorExchange.Contents(indicators: []).collectionChanges(to: mac) == ([], []))
    }

    /// A Security Extension older than the release that first runs each part of a file is named with what it can't
    /// run: 3.2 for sequences, 3.4 for thresholds and for collections, carried or named by an indicator.
    func testAnOlderSecurityExtensionIsToldWhatItCantRun() throws {
        let steps = [IndicatorSequence.Step(name: "first", predicate: "event.exec != nil"),
                     IndicatorSequence.Step(name: "second", predicate: "event.exec != nil")]
        let sequence = Indicator(name: "Sequence", description: "", symbol: "star", color: .blue,
                                 rule: .sequence(IndicatorSequence(order: .ordered, within: 5, steps: steps)))
        let threshold = Indicator(name: "Threshold", description: "", symbol: "star", color: .blue, rule: .threshold(
            IndicatorThreshold(predicate: "event.exec != nil", matches: 2, within: 60)))
        let all = IndicatorExchange.Contents(indicators: [sequence, threshold, collectionUser("Launched")])
        let notice = { (release: String, what: String) in
            "The Security Extension is older than \(release), so it can't run the file's \(what). Update the "
                + "Security Extension to import it."
        }
        XCTAssertEqual(all.refusal(by: ReleaseVersion(3, 1, 0)), notice("3.4", "sequences, thresholds and collections"))
        XCTAssertEqual(all.refusal(by: ReleaseVersion(3, 2, 0)), notice("3.4", "thresholds and collections"))
        XCTAssertNil(all.refusal(by: ReleaseVersion(3, 4, 0)))
        XCTAssertEqual(IndicatorExchange.Contents(indicators: [sequence]).refusal(by: ReleaseVersion(3, 1, 0)),
                       notice("3.2", "sequences"))
        let programs = try IndicatorCollections([programNames()])
        let carried = IndicatorExchange.Contents(indicators: [], collections: programs)
        XCTAssertEqual(carried.refusal(by: ReleaseVersion(3, 3, 0)), notice("3.4", "collections"))
        XCTAssertNil(IndicatorExchange.Contents(indicators: [threshold]).refusal(by: Indicator.engineVersion))
    }

    /// Import asks before it replaces a collection, naming each, and says nothing when it replaces none.
    func testImportAsksBeforeItReplacesACollection() throws {
        let mac = try IndicatorCollections([launchFolders(), programNames()])
        let same = IndicatorExchange.Contents(indicators: [], collections: try IndicatorCollections([launchFolders()]))
        XCTAssertNil(same.replacementQuestion(for: mac))
        let one = IndicatorExchange.Contents(indicators: [], collections: try IndicatorCollections([
            programNames(["curl"]), launchFolders("agent_folders"),
        ]))
        let asked = try XCTUnwrap(one.replacementQuestion(for: mac))
        XCTAssertEqual(asked.title, "Replace the collection $programs?")
        XCTAssertEqual(asked.message, "This Mac already has $programs with other entries. Replacing it changes what "
                       + "every indicator that uses it finds, for every user of this Mac.")
        let two = IndicatorExchange.Contents(indicators: [], collections: try IndicatorCollections([
            programNames(["curl"]), launchFolders(entries: [.init(.literal, "/x")]),
        ]))
        let both = try XCTUnwrap(two.replacementQuestion(for: mac))
        XCTAssertEqual(both.title, "Replace 2 collections?")
        XCTAssertEqual(both.message, "This Mac already has $launch_folders and $programs with other entries. "
                       + "Replacing them changes what every indicator that uses them finds, for every user of this "
                       + "Mac.")
    }

    /// What an import did reads as before for a file without collections, names the collections it added and
    /// replaced, and for a file of collections alone, counts them.
    func testAnImportSaysWhatItDid() throws {
        let marked = "One the Security Extension can't run is marked, and never found until it's fixed."
        let mac = IndicatorSet(Indicator.defaults, collections: try IndicatorCollections([programNames()]))
        let plain = IndicatorExchange.Contents(indicators: [ownIndicator("Plain", "TRUEPREDICATE"),
                                                            Indicator.defaults[0]])
        let before = plain.outcome(into: mac)
        XCTAssertEqual(before.title, "Imported 2 indicators")
        XCTAssertEqual(before.message, "1 added, 1 replaced, for every user of this Mac. " + marked)

        let brought = try IndicatorCollections([launchFolders(), programNames(["curl"])])
        let carried = IndicatorExchange.Contents(indicators: [collectionUser("Launched")], collections: brought)
        let both = carried.outcome(into: mac)
        XCTAssertEqual(both.title, "Imported 1 indicator")
        XCTAssertEqual(both.message, "1 added, 0 replaced, for every user of this Mac. It added the collection "
                       + "$launch_folders and replaced $programs. " + marked)

        let only = IndicatorExchange.Contents(indicators: [], collections: try IndicatorCollections([
            launchFolders(), launchFolders("agent_folders"),
        ]))
        XCTAssertEqual(only.outcome(into: mac).title, "Imported 2 collections")
        XCTAssertEqual(only.outcome(into: mac).message,
                       "It added the collections $agent_folders and $launch_folders.")
        let replacing = IndicatorExchange.Contents(indicators: [], collections: try IndicatorCollections([
            programNames(["curl"]),
        ]))
        XCTAssertEqual(replacing.outcome(into: mac).title, "Imported 1 collection")
        XCTAssertEqual(replacing.outcome(into: mac).message, "It replaced the collection $programs.")
        let unchanged = IndicatorExchange.Contents(indicators: [], collections: mac.collections)
        XCTAssertEqual(unchanged.outcome(into: mac).message, "This Mac already had it as it is.")
    }
}
