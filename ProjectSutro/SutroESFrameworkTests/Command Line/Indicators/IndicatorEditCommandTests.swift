//
//  IndicatorEditCommandTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 11/8/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - macmonitor indicators edit, end to end
/// Runs `macmonitor indicators edit` and `export ID|NAME` end to end in one process, over a real NSXPC connection to
/// ``StreamService`` and a real indicator set: what each edit changes and says, the identity it keeps, the names it
/// refuses, `--restore`, edits from a file, and who may make them.
final class IndicatorEditCommandTests: XCTestCase {
    private var savedMutes = SavedMuteSet(testing: MuteStore(directory: URL(fileURLWithPath: "/nonexistent")))
    private var savedIndicators: SavedIndicatorSet?
    /// How many indicators Mac Monitor ships.
    private let shipped = Indicator.expandedDefaults.count
    /// The shipped indicator most tests edit: Property list modified, found by its identity, which every pack keeps.
    private let plist = Indicator.expandedDefaults.first { $0.id == Indicator.uuid(0x2A) }!

    /// A mute set and an indicator set in fresh directories.
    ///
    /// - Throws: If a directory can't be created.
    override func setUpWithError() throws {
        try super.setUpWithError()
        savedMutes = SavedMuteSet(testing: try makeMuteStore())
        savedIndicators = try makeExpandedIndicatorSet()
    }

    /// Run one indicators command against this test's sets and wait for it. Nothing may ask.
    ///
    /// - Parameters:
    ///   - invocation: The command.
    ///   - grant: What the caller may do: everything, as root may.
    ///   - file: What every file read holds, as JSON, if anything.
    /// - Returns: What it did.
    private func run(_ invocation: IndicatorInvocation, grant: CommandLineGrant = .everything,
                     file: Any? = nil) -> IndicatorRun {
        let data = file.flatMap { try? JSONSerialization.data(withJSONObject: $0, options: .fragmentsAllowed) }
        return runIndicators(invocation, savedMutes: savedMutes, savedIndicators: savedIndicators!, grant: grant,
                             readFile: { _ in data ?? Data() }) { _ in
            XCTFail("asked")
            return false
        }
    }

    /// Edit an indicator from its options.
    ///
    /// - Parameters:
    ///   - reference: Its ID or name.
    ///   - values: The options' values, as the parser keeps them.
    /// - Returns: What it did.
    private func edit(_ reference: String, _ values: [Indicator.EditableField: String]) -> IndicatorRun {
        run(.edit(IndicatorEdit(reference, .values(values))))
    }

    /// The set as it stands.
    ///
    /// - Returns: Its indicators, in order.
    /// - Throws: If `export` doesn't write an indicator file.
    private func current() throws -> [Indicator] {
        try IndicatorExchange.indicators(from: Data(run(.export()).output.utf8))
    }

    /// An edit keeps the indicator's identity, place and switch, so records, `--indicator ID` and the views stay
    /// with it, and says what it changed: a severity from and to, a predicate by name. A change to a shipped
    /// indicator's rule says it no longer follows Mac Monitor's updates, and how to bring it back.
    func testEditKeepsIdentityAndSaysWhatChanged() throws {
        let edited = edit(plist.name.uppercased(), [.predicate: IndicatorCommandLineTests.curl, .severity: "high"])
        XCTAssertEqual(edited.output, """
            Changed “\(plist.name)” (\(plist.id.uuidString)): predicate, \
            severity \(plist.severity.rawValue) to high. \
            \(shipped) indicators now.

            """)
        XCTAssertEqual(edited.errors, ["""
            macmonitor: “\(plist.name)” is one of Mac Monitor's own. Mac Monitor updates no longer change it: \
            'macmonitor indicators edit \(plist.id.uuidString) --restore' brings back this build's version.
            """])
        let after = try current()
        let index = try XCTUnwrap(Indicator.expandedDefaults.firstIndex(of: plist))
        XCTAssertEqual(after[index].id, plist.id)
        XCTAssertEqual(after[index].isEnabled, plist.isEnabled)
        XCTAssertEqual(plist.changedFields(to: after[index]), [.predicate, .severity])
        XCTAssertEqual(after.map(\.id), Indicator.expandedDefaults.map(\.id))
    }

    /// A tactic, technique or severity edit keeps a shipped indicator following Mac Monitor's updates, so it says
    /// nothing more, and says nothing again for one whose rule an earlier edit already changed. Tactics and
    /// techniques show from and to, none included.
    func testAClassificationEditHasNoWarning() throws {
        let edited = edit(plist.id.uuidString, [.tactic: "persistence", .technique: ""])
        XCTAssertEqual(edited.output, """
            Changed “\(plist.name)” (\(plist.id.uuidString)): tactic \
            \(plist.tactic?.name ?? "none") to Persistence, \
            technique \(plist.technique ?? "none") to none. \(shipped) indicators now.

            """)
        XCTAssertEqual(edited.errors, [])
        XCTAssertEqual(edit(plist.name, [.description: "Mine."]).errors.count, 1)
        let severity = edit(plist.name, [.severity: "high"])
        XCTAssertNoThrow(try severity.result?.get())
        XCTAssertEqual(severity.errors, [])
    }

    /// `--restore` puts every editable field back as this build ships it, quietly, and says so when there's nothing
    /// to put back. One of the user's own has nothing to restore (65).
    func testRestore() throws {
        XCTAssertNoThrow(try edit(plist.name, [.name: "Plist written", .severity: "high"]).result?.get())
        let restored = run(.edit(IndicatorEdit(plist.id.uuidString, .restore)))
        XCTAssertEqual(restored.output, """
            Restored “Plist written” (\(plist.id.uuidString)): name, severity high to \(plist.severity.rawValue). \
            \(shipped) indicators now.

            """)
        XCTAssertEqual(restored.errors, [])
        XCTAssertEqual(try current(), Indicator.expandedDefaults)
        XCTAssertEqual(run(.edit(IndicatorEdit(plist.name, .restore))).output,
                       "“\(plist.name)” is already Mac Monitor's own.\n")

        XCTAssertNoThrow(try run(.add(name: "Curl", predicate: IndicatorCommandLineTests.curl)).result?.get())
        XCTAssertEqual(run(.edit(IndicatorEdit("curl", .restore))).failure, CommandLineFailure(.dataError, """
            “Curl” isn't one of Mac Monitor's own, so it has nothing to restore.
            """))
    }

    /// A rename onto another indicator's name, in any case, is refused (65) and changes nothing. A change of case
    /// to its own name is a rename like any other.
    func testEditRefusesATakenNameButAllowsItsOwnCase() throws {
        let other = try XCTUnwrap(Indicator.expandedDefaults.first { $0.id != plist.id })
        XCTAssertEqual(edit(plist.name, [.name: other.name.uppercased()]).failure, CommandLineFailure(.dataError, """
            An indicator is already named \(IndicatorTable.describe(other)). Choose another name.
            """))
        XCTAssertEqual(try current(), Indicator.expandedDefaults)
        XCTAssertEqual(edit(plist.name, [.name: plist.name.uppercased()]).output, """
            Changed “\(plist.name)” (\(plist.id.uuidString)): name. \(shipped) indicators now.

            """)
        XCTAssertTrue(try current().contains { $0.name == plist.name.uppercased() })
    }

    /// The indicator is found as `remove` finds one: a name two share is refused with their IDs, and one no
    /// indicator has suggests the name meant. Both are 65.
    func testEditFindsOneIndicator() throws {
        let twins = (0..<2).map { _ in ownIndicator("Twin", IndicatorCommandLineTests.curl) }
        let file = try indicatorFile(of: twins, named: "twins.json")
        XCTAssertNoThrow(try runIndicators(.importFile(path: file.path, replace: false, confirmed: true),
                                           savedMutes: savedMutes, savedIndicators: savedIndicators!).result?.get())
        XCTAssertEqual(edit("twin", [.severity: "high"]).failure, CommandLineFailure(.dataError, """
            2 indicators are named “twin”. Name the one you mean by its ID: \(twins[0].id.uuidString), \
            \(twins[1].id.uuidString).
            """))
        // Its name with the next to last letter left out.
        let typo = String(plist.name.dropLast(2) + plist.name.suffix(1))
        XCTAssertEqual(edit(typo, [.severity: "high"]).failure, CommandLineFailure(.dataError, """
            No indicator has the ID or name “\(typo)”. Did you mean '\(plist.name)'? Run 'macmonitor indicators \
            list' to see them.
            """))
        XCTAssertEqual(edit(twins[1].id.uuidString, [.severity: "high"]).failure, nil)
    }

    /// An edit to what the indicator already has says so, succeeds, and changes nothing.
    func testEditNoChangeSaysSo() throws {
        let unchanged = edit(plist.name, [.severity: plist.severity.rawValue, .name: plist.name])
        XCTAssertNoThrow(try unchanged.result?.get())
        XCTAssertEqual(unchanged.output, "“\(plist.name)” already has that.\n")
        XCTAssertEqual(try current(), Indicator.expandedDefaults)
    }

    /// `--file` takes the editable keys the file's one indicator has, and nothing else: not its switch, its views,
    /// nor a key this build doesn't know. `export ID` writes one to start from.
    func testEditFileTakesOnlyThePresentKeys() throws {
        let partial: [String: Any] = ["severity": "high", "isEnabled": !plist.isEnabled, "showsInGroups": true,
                                      "tableMark": "off", "tableMarks": [], "weight": 7]
        let edited = run(.edit(IndicatorEdit(plist.name, .file("one.json", confirmed: true))), file: partial)
        XCTAssertEqual(edited.output, """
            Changed “\(plist.name)” (\(plist.id.uuidString)): severity \(plist.severity.rawValue) to high. \
            \(shipped) indicators now.

            """)
        var expected = plist
        expected.severity = .high
        XCTAssertEqual(try current().first { $0.id == plist.id }, expected)

        let exported = run(.export([plist.id.uuidString])).output
        XCTAssertEqual(try IndicatorExchange.indicators(from: Data(exported.utf8)), [expected])
        var entry = try XCTUnwrap(IndicatorExchange.entryObjects(from: Data(exported.utf8)).first)
        entry["symbol"] = "star"
        entry["tactic"] = NSNull()
        let file = ["format": IndicatorExchange.format, "version": IndicatorExchange.version,
                    "indicators": [entry]] as [String: Any]
        XCTAssertEqual(run(.edit(IndicatorEdit(plist.id.uuidString, .file("-", confirmed: true))), file: file).output,
                       """
                       Changed “\(plist.name)” (\(plist.id.uuidString)): symbol, tactic \
                       \(plist.tactic?.name ?? "none") to none. \(shipped) indicators now.

                       """)
    }

    /// A file with some of a sequence's keys edits it as it does a rule on one event: its severity and name change,
    /// and its steps stay, though the file names no rule.
    func testEditFileKeepsASequencesSteps() throws {
        let entry = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(IndicatorSequenceTests.packEntry.utf8))
                                  as? [String: Any])
        let file = ["format": IndicatorExchange.format, "version": IndicatorExchange.version,
                    "indicators": [entry]] as [String: Any]
        XCTAssertNil(run(.importFile(path: "pack.json", replace: false, confirmed: true), file: file).failure)
        let sequence = try XCTUnwrap(try current().first { $0.id.uuidString == entry["id"] as? String })
        let edited = run(.edit(IndicatorEdit(sequence.name, .file("one.json", confirmed: true))),
                         file: ["severity": "high", "name": "Renamed"])
        XCTAssertNil(edited.failure, edited.failure?.message ?? "")
        var expected = sequence
        (expected.severity, expected.name) = (.high, "Renamed")
        XCTAssertEqual(try current().first { $0.id == sequence.id }, expected)
    }

    /// `--predicate` replaces a threshold's predicate and keeps its count, window, keys and what follows a tag. A
    /// sequence's steps each have their own, so it's refused for one (65), pointing to `--file`, and nothing changes.
    func testEditPredicateKeepsAThresholdAndRefusesASequence() throws {
        let entries = try [IndicatorThresholdTests.packEntry, IndicatorSequenceTests.packEntry].map { json in
            try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])
        }
        let file = ["format": IndicatorExchange.format, "version": IndicatorExchange.version,
                    "indicators": entries] as [String: Any]
        XCTAssertNil(run(.importFile(path: "pack.json", replace: false, confirmed: true), file: file).failure)
        let imported = try current()
        let counted = try XCTUnwrap(imported.first { $0.rule.kind == .threshold })
        let sequence = try XCTUnwrap(imported.first { $0.rule.kind == .sequence })
        let edited = edit(counted.name, [.predicate: IndicatorCommandLineTests.curl])
        XCTAssertNil(edited.failure, edited.failure?.message ?? "")
        var expected = try XCTUnwrap(counted.threshold)
        expected.predicate = IndicatorCommandLineTests.curl
        XCTAssertEqual(try current().first { $0.id == counted.id }?.rule, .threshold(expected))
        let refused = try XCTUnwrap(edit(sequence.name, [.predicate: IndicatorCommandLineTests.curl]).failure)
        XCTAssertEqual(refused.exit, .dataError)
        let advice = "“\(sequence.name)” is a sequence, and each of its steps has its own predicate. Change them with "
        XCTAssertTrue(refused.message.hasPrefix(advice + "--file"), refused.message)
        XCTAssertEqual(try current().first { $0.id == sequence.id }, sequence)
    }

    /// A file's `predicate` without a `kind` replaces a threshold's predicate as `--predicate` does, keeping its count,
    /// and is refused for a sequence (65). A `threshold` or `sequence` without its `kind` is refused (65), not read as
    /// a rule on one event. Only an entry that names its `kind` replaces the whole rule, and the answer and the
    /// question name what changed: a threshold's count from and to, and a kind from and to.
    func testEditFileKeepsAThresholdUnlessItNamesAKind() throws {
        let entries = try [IndicatorThresholdTests.packEntry, IndicatorSequenceTests.packEntry].map { json in
            try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])
        }
        let pack = ["format": IndicatorExchange.format, "version": IndicatorExchange.version,
                    "indicators": entries] as [String: Any]
        XCTAssertNil(run(.importFile(path: "pack.json", replace: false, confirmed: true), file: pack).failure)
        let imported = try current(), count = imported.count
        let counted = try XCTUnwrap(imported.first { $0.rule.kind == .threshold })
        let sequence = try XCTUnwrap(imported.first { $0.rule.kind == .sequence })
        let threshold = try XCTUnwrap(counted.threshold)
        let fileEdit = { (target: Indicator, entry: [String: Any]) in
            self.run(.edit(IndicatorEdit(target.id.uuidString, .file("one.json", confirmed: true))), file: entry)
        }
        let unusable = "“one.json” can't be used to edit an indicator. "
        let refusals: [(Indicator, [String: Any], String)] = [
            (sequence, ["predicate": IndicatorCommandLineTests.curl], "“\(sequence.name)” is a sequence, and each of "
                + #"its steps has its own predicate. Change them with its "kind" and "sequence" in place of "#
                + #""predicate"."#),
            (counted, ["threshold": ["predicate": "TRUEPREDICATE"]], #"Its threshold needs "kind": "threshold" beside "#
                + "it."),
            (counted, ["sequence": ["steps": []], "severity": "high"], #"Its sequence needs "kind": "sequence" beside "#
                + "it."),
        ]
        for (target, entry, reason) in refusals {
            XCTAssertEqual(fileEdit(target, entry).failure, CommandLineFailure(.dataError, unusable + reason), reason)
        }
        XCTAssertEqual(try current(), imported)

        let predicate = fileEdit(counted, ["predicate": IndicatorCommandLineTests.curl])
        XCTAssertEqual(predicate.output, """
            Changed “\(counted.name)” (\(counted.id.uuidString)): predicate. \(count) indicators now.

            """)
        var expected = threshold
        expected.predicate = IndicatorCommandLineTests.curl
        XCTAssertEqual(try current().first { $0.id == counted.id }?.rule, .threshold(expected))

        var more = expected
        more.matches = 20
        let moreEntry: [String: Any] = ["kind": "threshold", "threshold": [
            "predicate": more.predicate, "matches": 20, "within": more.within, "by": more.by,
            "suppress": try XCTUnwrap(more.suppress)]]
        XCTAssertEqual(fileEdit(counted, moreEntry).output, """
            Changed “\(counted.name)” (\(counted.id.uuidString)): threshold “\(expected.summary)” to \
            “\(more.summary)”. \(count) indicators now.

            """)
        let counting = try XCTUnwrap(try current().first { $0.id == counted.id })
        XCTAssertEqual(counting.rule, .threshold(more))

        let oneEvent: [String: Any] = ["kind": "event", "predicate": IndicatorCommandLineTests.curl]
        XCTAssertEqual(fileEdit(counted, oneEvent).output, """
            Changed “\(counted.name)” (\(counted.id.uuidString)): rule (threshold to one event). \
            \(count) indicators now.

            """)
        var event = counting
        event.rule = .event(IndicatorCommandLineTests.curl)
        XCTAssertEqual(IndicatorCommand.PendingChange.editing(counting, to: event, fields: [.predicate, .severity],
                                                              from: "“one.json”")
            .question, "Change “\(counted.name)”'s rule (threshold to one event) and severity from “one.json”?")
    }

    /// What `--file` refuses (65), changing nothing: another indicator's identity, several indicators, a tactic or
    /// severity this build doesn't know, a blank name, another kind of rule, a value that can't be read, and what
    /// isn't indicators.
    func testEditFileRefusals() throws {
        let edit = IndicatorInvocation.edit(IndicatorEdit(plist.name, .file("one.json", confirmed: true)))
        let other = UUID().uuidString
        let refusals: [(Any, String)] = [
            (["id": other, "severity": "high"], "edit keeps an indicator's ID; “one.json”'s is \(other)."),
            ([["severity": "high"], ["severity": "low"]], "An edit takes one indicator; “one.json” has 2."),
            (["tactic": "hiding"], "“one.json” can't be used to edit an indicator. Its tactic 'hiding' isn't an "
                + "ATT&CK tactic."),
            (["severity": "critical"], "“one.json” can't be used to edit an indicator. Its severity must be low, "
                + "medium or high, not 'critical'."),
            (["severity": 3], "“one.json” can't be used to edit an indicator. Its severity must be low, medium or "
                + "high, not '3'."),
            (["name": "  "], "The name can't be empty."),
            (["name": ""], "The name can't be empty."),
            (["predicate": 3], "“one.json” can't be used to edit an indicator. An indicator in the file has a value "
                + "for predicate that can't be read."),
            (["format": "mutes", "indicators": []], "“one.json” can't be used to edit an indicator. The file isn't "
                + "Mac Monitor indicators."),
        ]
        for (file, message) in refusals {
            XCTAssertEqual(run(edit, file: file).failure, CommandLineFailure(.dataError, message), message)
        }
        let kind = try XCTUnwrap(run(edit, file: ["kind": "chain", "severity": "high"]).failure)
        XCTAssertEqual(kind.exit, .dataError)
        XCTAssertTrue(kind.message.contains("It's a rule of kind chain"), kind.message)
        let sequence = try XCTUnwrap(run(edit, file: ["kind": "sequence", "severity": "high"]).failure)
        XCTAssertEqual(sequence.exit, .dataError)
        XCTAssertTrue(sequence.message.contains("has no sequence"), sequence.message)
        let open = "event.open != nil"
        let threshold = try XCTUnwrap(run(edit, file: ["kind": "threshold", "predicate": open]).failure)
        XCTAssertEqual(threshold.exit, .dataError)
        XCTAssertTrue(threshold.message.contains("has no threshold"), threshold.message)
        let long = try XCTUnwrap(run(edit, file: ["name": String(repeating: "n", count: 200)]).failure)
        XCTAssertEqual(long.exit, .dataError)
        XCTAssertEqual(try current(), Indicator.expandedDefaults)
    }

    /// `export ID|NAME...` writes only the indicators named, in the order named, each once. One no indicator has is
    /// refused (65) and nothing is written.
    func testExportNamedIndicators() throws {
        let keychain = try XCTUnwrap(Indicator.expandedDefaults.first { $0.name == "Keychain opened" })
        let exported = run(.export(["keychain opened", plist.id.uuidString, keychain.id.uuidString]))
        XCTAssertEqual(try IndicatorExchange.indicators(from: Data(exported.output.utf8)), [keychain, plist])
        let unknown = run(.export(["Nope"]))
        XCTAssertEqual(unknown.failure?.exit, .dataError)
        XCTAssertEqual(unknown.output, "")
    }

    /// Names reach the terminal escaped, in an edit's answer and its warning.
    func testNamesAreEscaped() throws {
        let renamed = edit(plist.name, [.name: "Evil\u{1B}[31m"])
        XCTAssertTrue(renamed.output.hasPrefix("Changed “\(plist.name)” ("), renamed.output)
        let again = edit(plist.id.uuidString, [.symbol: "star"])
        XCTAssertTrue(again.output.hasPrefix(#"Changed “Evil\x1B[31m” ("#), again.output)
        XCTAssertTrue(again.errors.first?.contains(#"“Evil\x1B[31m” is one of"#) == true, "\(again.errors)")
        XCTAssertFalse((again.output + again.errors.joined()).unicodeScalars.contains { $0.value == 0x1B })
    }

    /// A caller who may only stream can't edit (77), and one who may change the set, as root may, can.
    func testAccess() throws {
        let values = IndicatorEdit.Change.values([.severity: "high"])
        let refused = try XCTUnwrap(run(.edit(IndicatorEdit(plist.name, values)), grant: .streaming).failure)
        XCTAssertEqual(refused.exit, .noPermission)
        XCTAssertEqual(refused.message, CommandLineAccess.needsChanges)
        XCTAssertEqual(try current(), Indicator.expandedDefaults)
        XCTAssertNoThrow(try run(.edit(IndicatorEdit(plist.name, values)), grant: .everything).result?.get())
    }
}
