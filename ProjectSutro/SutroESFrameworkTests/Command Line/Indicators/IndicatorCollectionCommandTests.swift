//
//  IndicatorCollectionCommandTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - macmonitor indicators and collections
/// `macmonitor indicators` end to end with the Mac's collections: `export` and `list --format json` carry the ones
/// their indicators use, and write what they always did when none is used. `import` brings a file's collections and
/// indicators in one change, says the collections it adds and replaces, and replaces one with other entries only
/// once someone said yes. `show` lists the collections a rule uses, and `add` and `edit` check each against the
/// Mac's. A Security Extension older than 3.4 is told about before anything is sent.
final class IndicatorCollectionCommandTests: XCTestCase {
    private var savedMutes = SavedMuteSet(testing: MuteStore(directory: URL(fileURLWithPath: "/nonexistent")))
    private var savedIndicators: SavedIndicatorSet?

    /// Property list modified, found by its identity, which every pack keeps.
    private let plist = Indicator.expandedDefaults.first { $0.id == Indicator.uuid(0x2A) }!
    /// What a Security Extension older than 3.4 is refused with.
    private let older34 = CommandLineFailure(.unavailable, """
        The Security Extension is older than 3.4. Open Mac Monitor to update it.
        """)

    /// A mute set and an indicator set in fresh directories.
    ///
    /// - Throws: If a directory can't be created.
    override func setUpWithError() throws {
        try super.setUpWithError()
        savedMutes = SavedMuteSet(testing: try makeMuteStore())
        savedIndicators = try makeExpandedIndicatorSet()
    }

    /// Run one indicators command against this test's sets and wait for it.
    ///
    /// - Parameters:
    ///   - invocation: The command.
    ///   - readFile: Reads a file, unless the real reader is wanted.
    ///   - confirm: Answers the question the command asks: by default there's no one to ask.
    /// - Returns: What it did.
    private func run(_ invocation: IndicatorInvocation, readFile: ((String) throws -> Data)? = nil,
                     confirm: @escaping (String) -> Bool? = { _ in nil }) -> IndicatorRun {
        runIndicators(invocation, savedMutes: savedMutes, savedIndicators: savedIndicators!, readFile: readFile,
                      confirm: confirm)
    }

    /// Run one indicators command against a Security Extension that lists its set and answers each change ok.
    ///
    /// - Parameters:
    ///   - invocation: The command.
    ///   - service: The Security Extension.
    ///   - file: What every file read holds.
    /// - Returns: What it did.
    /// - Throws: If the command never finishes.
    private func run(_ invocation: IndicatorInvocation, against service: ServiceHoldingChanges,
                     file: Data) throws -> IndicatorRun {
        let client = StreamClient(connection: NSXPCConnection(listenerEndpoint: service.endpoint), requirement: nil)
        client.activate(receiving: TestStreamReader()) { _ in }
        defer { client.invalidate() }
        let (output, errors) = (BufferOutput(), DiagnosticLines())
        let command = IndicatorCommand(client: client, output: output, diagnose: errors.append,
                                       confirm: { _ in nil }, readFile: { _ in file }, timeout: .seconds(10))
        let result = try awaitCallback(timeout: 30) { command.run(invocation, completion: $0) }
        return IndicatorRun(result: result, output: output.text, errors: errors.all)
    }

    /// The Mac's indicators and collections, as the Security Extension lists them.
    private var listed: IndicatorSet {
        IndicatorSet(savedIndicators!.send(IndicatorRequest(.list)))
    }

    /// Give the Mac collections, and indicators that use them, in one change.
    ///
    /// - Parameters:
    ///   - collections: The collections.
    ///   - indicators: The indicators that come with them, if any.
    private func give(_ collections: [IndicatorCollection], indicators: [Indicator] = []) {
        let reply = savedIndicators!.send(IndicatorRequest(.setCollections, indicators: indicators,
                                                           collections: collections))
        XCTAssertEqual(reply.status, .ok, reply.failure ?? "")
    }

    /// A file of indicators that carries collections, as an export writes one.
    ///
    /// - Parameters:
    ///   - indicators: The indicators.
    ///   - collections: The collections.
    ///   - name: The file's name.
    /// - Returns: The file.
    /// - Throws: If it can't be written.
    private func file(of indicators: [Indicator], carrying collections: [IndicatorCollection],
                      named name: String) throws -> URL {
        let data = try IndicatorExchange.data(of: indicators, collections: collections)
        return try temporaryFile(containing: String(decoding: data, as: UTF8.self), named: name)
    }

    // MARK: Export

    /// An export of indicators that use collections is version 3 and carries the ones they use, and no other the Mac
    /// has. `list --format json` writes the same file, and an export of one indicator carries only its collections.
    func testExportCarriesTheCollectionsItsIndicatorsUse() throws {
        let user = collectionUser("Launch agent run")
        give([launchFolders(), programNames()], indicators: [user])
        let exported = run(.export())
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(exported.output.utf8)) as? [String: Any])
        XCTAssertEqual(object["version"] as? Int, 3)
        let set = listed
        XCTAssertEqual(try IndicatorExchange.contents(from: Data(exported.output.utf8)),
                       .init(indicators: set.indicators, collections: try IndicatorCollections([launchFolders()])))
        XCTAssertEqual(run(.list(format: .json)).output, exported.output)

        let named = try [user.id, plist.id].map { id in try XCTUnwrap(set.indicators.first { $0.id == id }) }
        let expected = try IndicatorExchange.data(of: named, collections: [launchFolders()])
        XCTAssertEqual(run(.export([user.name, plist.name])).output, String(decoding: expected, as: UTF8.self) + "\n")
    }

    /// Indicators that use no collection export, and list as JSON, byte for byte as before collections, without a
    /// `collections` key, whether or not the Mac has collections.
    func testWithoutAUseExportAndJSONListAreAsBefore() throws {
        let indicators = savedIndicators!.send(IndicatorRequest(.list)).indicators
        let before = String(decoding: try IndicatorExchange.data(of: indicators), as: UTF8.self) + "\n"
        XCTAssertEqual(run(.export()).output, before)
        XCTAssertEqual(run(.list(format: .json)).output, before)
        XCTAssertFalse(before.contains(#""collections""#))

        give([launchFolders(), programNames()])
        XCTAssertEqual(run(.export()).output, before)
        XCTAssertEqual(run(.list(format: .json)).output, before)
        let saved = try XCTUnwrap(indicators.first { $0.id == plist.id })
        XCTAssertEqual(run(.export([plist.name])).output,
                       String(decoding: try IndicatorExchange.data(of: [saved]), as: UTF8.self) + "\n")
    }

    // MARK: Import

    /// An import of a file with collections sends its collections and indicators in one request: `setCollections`,
    /// or with `--replace` a `replace` that carries them. A file without collections is the `add` it always was.
    func testAnImportIsOneRequest() throws {
        let service = ServiceHoldingChanges(answering: .ok)
        let carrying = try IndicatorExchange.data(of: [collectionUser("Launch agent run")],
                                                  collections: [launchFolders()])
        let plain = try IndicatorExchange.data(of: [ownIndicator("Plain", "TRUEPREDICATE")])
        for (file, replace) in [(carrying, false), (carrying, true), (plain, false)] {
            let result = try XCTUnwrap(try run(.importFile(path: "c.json", replace: replace, confirmed: true),
                                               against: service, file: file).result)
            XCTAssertNoThrow(try result.get(), "\(replace)")
        }
        XCTAssertEqual(service.heldChanges, [.setCollections, .replace, .add])
    }

    /// An import says the collections it adds, after what it does to the indicators, and adds them with its
    /// indicators. The same file again changes nothing, so nothing is asked.
    func testAnImportAddsTheFilesCollectionsWithItsIndicators() throws {
        let user = collectionUser("Launch agent run")
        let url = try file(of: [user], carrying: [launchFolders()], named: "agents.json")
        let count = Indicator.expandedDefaults.count
        let questions = DiagnosticLines()
        let imported = run(.importFile(path: url.path, replace: false)) { questions.append($0); return true }
        XCTAssertEqual(imported.output, "Added the file's indicators to this Mac's: \(count + 1) indicators now. "
                       + "It added the collection $launch_folders.\n")
        XCTAssertEqual(questions.all, ["""
            Add the 1 indicator from “\(url.path)” to this Mac's indicators? Each replaces the indicator with its ID.
            It adds 1 indicator, removes 0 and changes 0: \(count) indicators now, \(count + 1) after.
            It adds the collection $launch_folders.
            \(IndicatorCommand.reach)
            """])
        XCTAssertEqual(listed.collections.all, [launchFolders()])
        XCTAssertTrue(listed.indicators.contains { $0.id == user.id })

        let again = run(.importFile(path: url.path, replace: false)) { XCTFail("Asked: \($0)"); return false }
        XCTAssertEqual(again.output, "This Mac's indicators already had the file's: \(count + 1) indicators now.\n")
    }

    /// A file of collections alone asks about the collections, and says it imported them. The same file again
    /// changes nothing.
    func testAFileOfCollectionsAlone() throws {
        let url = try file(of: [], carrying: [programNames()], named: "programs.json")
        let questions = DiagnosticLines()
        let imported = run(.importFile(path: url.path, replace: false)) { questions.append($0); return true }
        XCTAssertEqual(imported.output, "Imported the file's collections. It added the collection $programs.\n")
        XCTAssertEqual(questions.all, ["""
            Add the 1 collection from “\(url.path)” to this Mac's collections? Each replaces the collection with its \
            name.
            It adds the collection $programs.
            \(IndicatorCommand.reach)
            """])
        XCTAssertEqual(listed.collections.all, [programNames()])
        let again = run(.importFile(path: url.path, replace: false)) { XCTFail("Asked: \($0)"); return false }
        XCTAssertEqual(again.output, "This Mac already had the file's collections.\n")
    }

    /// A collection the Mac has with other entries is replaced only once someone said yes: the question says what
    /// replacing it does. With no one to ask it's 64, and a no is 1, both leaving it. `--yes` replaces it unasked.
    func testACollectionWithOtherEntriesIsReplacedOnlyOnceConfirmed() throws {
        give([launchFolders()], indicators: [collectionUser("Launch agent run")])
        let narrower = launchFolders(entries: [.init(.subpath, "/Library/LaunchDaemons")])
        let other = collectionUser("Launch daemon run")
        let url = try file(of: [other], carrying: [narrower], named: "narrower.json")
        let invocation = IndicatorInvocation.importFile(path: url.path, replace: false)
        XCTAssertEqual(run(invocation).failure?.exit, .usage)
        XCTAssertEqual(run(invocation) { _ in false }.failure, .declined)
        XCTAssertEqual(listed.collections.all, [launchFolders()])

        let count = Indicator.expandedDefaults.count + 1
        let questions = DiagnosticLines()
        let replaced = run(invocation) { questions.append($0); return true }
        XCTAssertEqual(replaced.output, "Added the file's indicators to this Mac's: \(count + 1) indicators now. "
                       + "It replaced the collection $launch_folders.\n")
        XCTAssertEqual(questions.all, ["""
            Add the 1 indicator from “\(url.path)” to this Mac's indicators? Each replaces the indicator with its ID.
            It adds 1 indicator, removes 0 and changes 0: \(count) indicators now, \(count + 1) after.
            It replaces the collection $launch_folders. Replacing it changes what every indicator that uses it finds.
            \(IndicatorCommand.reach)
            """])
        XCTAssertEqual(listed.collections.all, [narrower])

        let wider = launchFolders(entries: launchFolders().entries + narrower.entries)
        let both = try file(of: [], carrying: [wider, programNames()], named: "wider.json")
        let confirmed = run(.importFile(path: both.path, replace: false, confirmed: true)) { _ in
            XCTFail("Asked with --yes")
            return false
        }
        XCTAssertEqual(confirmed.output, "Imported the file's collections. It added the collection $programs and "
                       + "replaced $launch_folders.\n")
        XCTAssertEqual(listed.collections.all, [wider, programNames()])
    }

    /// A saved collection this build can't read, which the list names, is replaced by one with its name only once
    /// someone said yes, as one with other entries is.
    func testACollectionThisBuildCantReadIsReplacedOnlyOnceConfirmed() throws {
        let directory = try makeIndicatorDirectory()
        let newer: [String: Any] = ["kind": "collection", "collection": [
            "name": "launch_folders", "entries": [["kind": "glob", "value": "*"]],
        ]]
        let object: [String: Any] = ["version": 1, "saved": ["entries": [newer], "deleted": []]]
        try writeIndicatorFile(JSONSerialization.data(withJSONObject: object), in: directory)
        savedIndicators = try makeExpandedIndicatorSet(in: directory)
        savedIndicators?.load()
        let url = try file(of: [], carrying: [launchFolders()], named: "folders.json")
        let invocation = IndicatorInvocation.importFile(path: url.path, replace: false)
        XCTAssertEqual(run(invocation).failure?.exit, .usage)

        let questions = DiagnosticLines()
        let imported = run(invocation) { questions.append($0); return true }
        XCTAssertEqual(imported.output, "Imported the file's collections. It replaced the collection "
                       + "$launch_folders.\n", imported.failure.map { "\($0)" } ?? "")
        XCTAssertEqual(questions.all, ["""
            Add the 1 collection from “\(url.path)” to this Mac's collections? Each replaces the collection with its \
            name.
            It replaces the collection $launch_folders. Replacing it changes what every indicator that uses it finds.
            \(IndicatorCommand.reach)
            """])
        XCTAssertEqual(listed.collections.all, [launchFolders()])
    }

    /// `--replace` makes the set exactly the file's indicators and brings its collections in the same change. A file
    /// of collections alone would leave no indicators, so it's refused (65).
    func testReplaceBringsTheFilesCollections() throws {
        let user = collectionUser("Launch agent run")
        let url = try file(of: [user], carrying: [launchFolders()], named: "only.json")
        let replaced = run(.importFile(path: url.path, replace: true, confirmed: true))
        XCTAssertEqual(replaced.output, "Replaced this Mac's indicators with the file's: 1 indicator now. It added "
                       + "the collection $launch_folders.\n")
        XCTAssertEqual(listed.indicators.map(\.id), [user.id])
        XCTAssertEqual(listed.collections.all, [launchFolders()])

        let bare = try file(of: [], carrying: [programNames()], named: "bare.json")
        XCTAssertEqual(run(.importFile(path: bare.path, replace: true, confirmed: true)).failure,
                       CommandLineFailure(.dataError, """
                           “\(bare.path)” couldn't be imported. The file has no indicators.
                           """))
        XCTAssertEqual(listed.collections.all, [launchFolders()])
    }

    /// A Security Extension older than 3.4 keeps no collections, so an import that carries or names one, and an add
    /// or edit whose predicate names one, is refused before anything is sent, saying to update it (69).
    func testAnOlderSecurityExtensionIsToldBeforeAnythingIsSent() throws {
        let older = ServiceHoldingChanges(answering: .ok, engine: nil, baseline: Indicator.expandedDefaults)
        let user = collectionUser("Launch agent run")
        let uses = try XCTUnwrap(user.predicate)
        let files = [try IndicatorExchange.data(of: [user], collections: [launchFolders()]),
                     try IndicatorExchange.data(of: [user]),
                     try IndicatorExchange.data(of: [], collections: [programNames()])]
        for (index, file) in files.enumerated() {
            for confirmed in [true, false] {
                let imported = try run(.importFile(path: "c.json", replace: false, confirmed: confirmed),
                                       against: older, file: file)
                XCTAssertEqual(imported.failure, older34, "\(index) \(confirmed)")
            }
        }
        let replacing = try run(.importFile(path: "c.json", replace: true, confirmed: true), against: older,
                                file: files[0])
        XCTAssertEqual(replacing.failure, older34)
        let changes: [IndicatorInvocation] = [
            .add(name: user.name, predicate: uses), .edit(IndicatorEdit(plist.name, .values([.predicate: uses]))),
            .edit(IndicatorEdit(plist.name, .file("one.json", confirmed: true))),
        ]
        let entry = try JSONSerialization.data(withJSONObject: ["predicate": uses])
        for change in changes {
            let refused = try run(change, against: older, file: entry)
            XCTAssertEqual(refused.failure, older34, "\(change)")
            XCTAssertEqual(refused.output, "", "\(change)")
        }
        XCTAssertEqual(older.heldChanges, [])
    }

    // MARK: Show, add and edit

    /// `show` lists the collections a rule names last, each with its number of entries, or that the Mac has none of
    /// that name. A rule that names none has no such row.
    func testShowListsTheCollectionsARuleUses() throws {
        let user = collectionUser("Launch agent run")
        give([launchFolders()], indicators: [user])
        let shown = run(.show([user.name, plist.name])).output.split(separator: "\n").map(String.init)
        XCTAssertEqual(shown.filter { $0.hasPrefix("  Collections") },
                       ["  Collections    $launch_folders (2 entries)"])

        let both = ownIndicator("Both", #"es_event_type == "ES_EVENT_TYPE_NOTIFY_EXEC" AND target_path IN "#
                                + "$launch_folders AND process.executable.path IN $programs")
        let one = try IndicatorCollections([launchFolders(entries: [.init(.subpath, "/Library/LaunchAgents")])])
        XCTAssertTrue(IndicatorTable.details([both], collections: one)
            .hasSuffix("  Collections    $launch_folders (1 entry), $programs (not on this Mac)\n"))
    }

    /// `add` and `edit` check each collection a predicate names against the Mac's, as the list has them: one the
    /// Mac has is taken, and one it doesn't is refused (65). `edit --file` leaves out the collections the file
    /// carries, since only an import brings them.
    func testAddAndEditCheckTheMacsCollections() throws {
        give([launchFolders()])
        let uses = try XCTUnwrap(collectionUser("x").predicate)
        let missing = try XCTUnwrap(collectionUser("x", in: "programs").predicate)
        let added = run(.add(name: "Launch agent run", predicate: uses))
        XCTAssertTrue(added.output.hasPrefix("Added “Launch agent run” (medium, "), added.output)
        XCTAssertEqual(run(.add(name: "Programs", predicate: missing)).failure, CommandLineFailure(.dataError, """
            The Security Extension can't run the predicate. There's no collection named $programs.
            """))
        let unknown = CommandLineFailure(.dataError, "The edit can't be made. There's no collection named $programs.")
        XCTAssertEqual(run(.edit(IndicatorEdit(plist.name, .values([.predicate: missing])))).failure, unknown)

        var carried = try XCTUnwrap(listed.indicators.first { $0.id == plist.id })
        carried.rule = .event(missing)
        let carrying = try IndicatorExchange.data(of: [carried], collections: [programNames()])
        let fromFile = { (data: Data) in
            self.run(.edit(IndicatorEdit(self.plist.name, .file("one.json", confirmed: true))),
                     readFile: { _ in data })
        }
        XCTAssertEqual(fromFile(carrying).failure, unknown)
        XCTAssertFalse(listed.collections.all.contains { $0.name == "programs" })
        let edited = fromFile(try JSONSerialization.data(withJSONObject: ["predicate": uses]))
        XCTAssertTrue(edited.output.hasPrefix("Changed “\(plist.name)” ("), edited.output)
        XCTAssertEqual(listed.indicators.first { $0.id == plist.id }?.predicate, uses)
    }

    /// The help says collections where it describes import, export and predicates, and its example of a use is one
    /// a predicate can make.
    func testTheHelpSaysWhereCollectionsGo() throws {
        let help = CommandLineHelp.text(for: "indicators").split(whereSeparator: \.isWhitespace).joined(separator: " ")
        for words in ["and the collections it carries, replacing those with the same name",
                      "as an indicator file to standard output, with the collections they use",
                      "and the collections an import adds or replaces, and ask first",
                      "as 'target_path IN $launch_folders'", "is version 3"] {
            XCTAssertTrue(help.contains(words), words)
        }
        let example = #"es_event_type == "ES_EVENT_TYPE_NOTIFY_EXEC" AND target_path IN $launch_folders"#
        XCTAssertEqual(IndicatorCollections.names(in: example), ["launch_folders"])
    }
}
