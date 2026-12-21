//
//  IndicatorCommandFailureTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 11/8/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - macmonitor indicators, when it can't finish
/// What `macmonitor indicators` says when it can't finish: indicators that can't be encoded, a change the Security
/// Extension doesn't answer in time, a kind of rule it can't run, and which failures say the Security Extension is
/// older than 3.1.
final class IndicatorCommandFailureTests: XCTestCase {
    /// An encoder that always fails.
    private struct EncodingFailed: LocalizedError {
        var errorDescription: String? { "Nothing encodes." }
    }

    /// How long a command waits for an answer the service gives: as long as `macmonitor` waits.
    private static let answered = DispatchTimeInterval.seconds(10)
    /// How long a command waits for a change the service holds. Nothing it answers waits this short.
    private static let held = DispatchTimeInterval.milliseconds(100)

    /// Run one indicators command against a Security Extension that lists its set but never answers a change.
    ///
    /// The set listed before a change always gets the long wait, since the service answers it. Only the command's
    /// own request waits as long as `timeout`.
    ///
    /// - Parameters:
    ///   - invocation: The command.
    ///   - service: The Security Extension.
    ///   - file: What every file read holds, as JSON: the first shipped indicator in an indicator file unless given.
    ///   - encode: Writes indicators and their collections as an indicator file: the real encoder unless given.
    ///   - timeout: How long to wait for the command's own request: ``answered`` unless given, ``held`` for a change
    ///     the service holds.
    /// - Returns: What it did.
    private func run(_ invocation: IndicatorInvocation, against service: ServiceHoldingChanges, file: Any? = nil,
                     encode: @escaping ([Indicator], [IndicatorCollection]) throws -> Data
                        = IndicatorExchange.data(of:collections:),
                     timeout: DispatchTimeInterval = IndicatorCommandFailureTests.answered) throws -> IndicatorRun {
        let client = StreamClient(connection: NSXPCConnection(listenerEndpoint: service.endpoint), requirement: nil)
        client.activate(receiving: TestStreamReader()) { _ in }
        defer { client.invalidate() }
        let (output, errors) = (BufferOutput(), DiagnosticLines())
        let file = try file.map { try JSONSerialization.data(withJSONObject: $0) }
            ?? IndicatorExchange.data(of: [Indicator.listedDefaults[0]])
        let command = IndicatorCommand(client: client, output: output, diagnose: errors.append,
                                       readFile: { _ in file }, encode: encode, timeout: timeout,
                                       listTimeout: Self.answered)
        let result = try awaitCallback(timeout: 30) { command.run(invocation, completion: $0) }
        return IndicatorRun(result: result, output: output.text, errors: errors.all)
    }

    /// `export` and `list --format json` fail (70) and write nothing when the indicators can't be encoded, so
    /// `export > backup.json` doesn't leave an empty file behind a success.
    func testIndicatorsThatCantBeEncodedFail() throws {
        let service = ServiceHoldingChanges()
        for invocation in [IndicatorInvocation.export(), .list(format: .json)] {
            let failed = try run(invocation, against: service) { _, _ in throw EncodingFailed() }
            XCTAssertEqual(failed.failure, CommandLineFailure(.software, """
                The indicators couldn't be written as JSON: Nothing encodes.
                """), "\(invocation)")
            XCTAssertEqual(failed.output, "", "\(invocation)")
        }
        let exported = try run(.export(), against: service)
        XCTAssertEqual(try IndicatorExchange.indicators(from: Data(exported.output.utf8)), Indicator.listedDefaults)
        XCTAssertTrue(exported.output.hasSuffix("}\n"))
    }

    /// A change the Security Extension reached but didn't answer in time may have been made, as a large import it's
    /// still compiling and saving may be: it says so and to list the set (69), rather than call the Security
    /// Extension older than `macmonitor`.
    func testAChangeThatTimesOutMayHaveBeenMade() throws {
        let service = ServiceHoldingChanges()
        let plist = try XCTUnwrap(Indicator.listedDefaults.first { $0.name == "Property list modified" })
        let changes: [IndicatorInvocation] = [
            .importFile(path: "big.json", replace: true, confirmed: true), .remove([plist.name]),
            .disable([plist.id.uuidString]), .add(name: "Curl", predicate: IndicatorCommandLineTests.curl),
            .edit(IndicatorEdit(plist.name, .values([.severity: "high"]))),
        ]
        for change in changes {
            let unanswered = try run(change, against: service, timeout: Self.held)
            XCTAssertEqual(unanswered.failure, .indicatorChangeUnanswered, "\(change)")
            XCTAssertEqual(unanswered.output, "", "\(change)")
            /// The wait may end before the change arrives. It's recorded before the next is sent.
            XCTAssertTrue(service.awaitChange(), "\(change)")
        }
        XCTAssertEqual(service.heldChanges, [.replace, .remove, .setEnabled, .add, .update])
        XCTAssertTrue(CommandLineFailure.indicatorChangeUnanswered.message.contains("'macmonitor indicators list'"))
        XCTAssertNoThrow(try run(.list(), against: service).result?.get())
    }

    /// A Security Extension that doesn't know `update`, as one would if it slipped to a later 3.1, answers an edit
    /// unsupported: it says the Security Extension is older (69), and nothing else is sent, an add least of all.
    func testAnEditTheExtensionDoesntKnowSaysItsOlder() throws {
        let service = ServiceHoldingChanges(answering: .unsupported)
        let plist = try XCTUnwrap(Indicator.listedDefaults.first { $0.name == "Property list modified" })
        let changes: [IndicatorEdit.Change] = [.values([.predicate: IndicatorCommandLineTests.curl]),
                                               .file("one.json", confirmed: true)]
        for change in changes {
            let edited = try run(.edit(IndicatorEdit(plist.id.uuidString, change)), against: service,
                                 file: ["severity": "high"])
            XCTAssertEqual(edited.failure, .olderSecurityExtension, "\(change)")
            XCTAssertEqual(edited.output, "", "\(change)")
        }
        XCTAssertEqual(service.heldChanges, [.update, .update])
    }

    /// A threshold sent to a Security Extension older than 3.4, or a sequence to one older than 3.2, is refused before
    /// anything is sent, saying to update it (69), rather than sent and refused as if `macmonitor` were the older
    /// one. An import of rules on one event lists nothing first.
    func testAKindTheExtensionCantRunSaysItsOlder() throws {
        let threshold = try JSONDecoder().decode(Indicator.self, from: Data(IndicatorThresholdTests.packEntry.utf8))
        let sequence = sequenceIndicator(SequenceEngineTests.ordered())
        let file = { (indicator: Indicator) in
            try JSONSerialization.jsonObject(with: IndicatorExchange.data(of: [indicator]))
        }
        let plist = try XCTUnwrap(Indicator.listedDefaults.first { $0.name == "Property list modified" })
        let counting: [String: Any] = ["kind": "threshold", "threshold": [
            "predicate": "event.open != nil", "matches": 10, "within": 60, "by": []]]
        let older34 = CommandLineFailure(.unavailable, """
            The Security Extension is older than 3.4. Open Mac Monitor to update it.
            """)
        let older33 = ServiceHoldingChanges(answering: .ok, engine: nil, baseline: Indicator.listedDefaults)
        let imported = try run(.importFile(path: "t.json", replace: false, confirmed: true), against: older33,
                               file: file(threshold))
        XCTAssertEqual(imported.failure, older34)
        let edited = try run(.edit(IndicatorEdit(plist.id.uuidString, .file("one.json", confirmed: true))),
                             against: older33, file: counting)
        XCTAssertEqual(edited.failure, older34)
        XCTAssertEqual(edited.output, "")
        XCTAssertEqual(older33.heldChanges, [])
        XCTAssertNoThrow(try run(.importFile(path: "s.json", replace: false, confirmed: true), against: older33,
                                 file: file(sequence)).result?.get())

        let older31 = ServiceHoldingChanges(answering: .ok, engine: nil)
        let sequenced = try run(.importFile(path: "s.json", replace: false, confirmed: true), against: older31,
                                file: file(sequence))
        XCTAssertEqual(sequenced.failure, CommandLineFailure(.unavailable, """
            The Security Extension is older than 3.2. Open Mac Monitor to update it.
            """))
        XCTAssertNoThrow(try run(.importFile(path: "e.json", replace: false, confirmed: true), against: older31)
            .result?.get())
        XCTAssertEqual(older31.heldChanges, [.add])
    }

    /// A connection cut off before any answer is a Security Extension older than 3.1, whatever was asked. No answer
    /// in time is one only for a list. A pack check that isn't answered in time may still be asking GitHub, and
    /// changed nothing (75). Any other failure is said as it is.
    func testWhichFailuresSayTheExtensionIsOlder() {
        XCTAssertEqual(CommandLineFailure.indicators(.noAnswer, to: .checkPack), .packCheckUnanswered)
        XCTAssertEqual(CommandLineFailure.packCheckUnanswered.exit, .temporaryFailure)
        let changes: [IndicatorRequest.Operation] = [.add, .remove, .setEnabled, .replace, .update, .installPack,
                                                     .setPackMode]
        for operation in changes + [.list] {
            XCTAssertEqual(CommandLineFailure.indicators(.refusedBeforeAnswer, to: operation), .indicatorsUnanswered)
            XCTAssertEqual(CommandLineFailure.indicators(.stopped, to: operation), .stopped)
        }
        XCTAssertEqual(CommandLineFailure.indicators(.noAnswer, to: .list), .indicatorsUnanswered)
        for operation in changes {
            XCTAssertEqual(CommandLineFailure.indicators(.noAnswer, to: operation), .indicatorChangeUnanswered)
        }
    }
}
