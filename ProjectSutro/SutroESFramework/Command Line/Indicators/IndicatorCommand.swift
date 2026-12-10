//
//  IndicatorCommand.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 11/8/26.
//

import Foundation
import os


// MARK: - Indicator command
/// `macmonitor indicators ...` (command line context): one change to the Mac's indicator set, or a look at it, and
/// what to write about the Security Extension's answer.
///
/// The Security Extension never reads a file: `import` reads it here, as the user running `macmonitor` (root, unless
/// Settings allows changes without `sudo`), at most ``IndicatorLimits/maxFileBytes``, and sends the indicators with
/// the collections the file carries (see `IndicatorCommand+Import.swift`). `export` writes the set, or the indicators
/// it names, with the collections they use, to standard output, so the shell creates the file, as the user.
/// `remove`, `enable`, `disable` and `edit` list the set first to find each indicator by its ID or name, then send
/// identities. `edit` sends only the fields it changes (see `IndicatorCommand+Edit.swift`).
///
/// `import` and `edit --file` change the set Mac Monitor and every stream run from a file, so they say what they
/// would change and ask first, unless given `--yes` (see `IndicatorCommand+Confirmation.swift`). Every name, reason
/// and notice the Security Extension sends is escaped for a terminal.
public final class IndicatorCommand {
    let client: StreamClient
    let output: StreamOutput
    /// Writes one line to standard error.
    let diagnose: (String) -> Void
    /// The last notice said, so asking first and answering don't say it twice.
    private let saidNotice = OSAllocatedUnfairLock<String?>(initialState: nil)
    /// Asks the user a yes-or-no question: `true` for yes, `false` for no, `nil` with no terminal to ask at.
    let confirm: (String) -> Bool?
    /// Reads a file to import or edit from, or standard input for `-`.
    private let readFile: (String) throws -> Data
    /// Writes indicators, and the collections they use, as an indicator file, for `export` and `list --format json`.
    private let encode: ([Indicator], [IndicatorCollection]) throws -> Data
    /// How long to wait for each answer. A Security Extension older than 3.1 cuts the connection off at the request.
    /// The timeout covers one that never answers.
    let timeout: DispatchTimeInterval
    /// How long to wait for the set a command lists before it acts on it, such as to find the indicators a change
    /// names.
    let listTimeout: DispatchTimeInterval
    /// How long to wait for an answer about a pack. The Security Extension may ask GitHub, download the pack and
    /// check whether its certificate was revoked before it answers.
    let packTimeout: DispatchTimeInterval

    /// - Parameters:
    ///   - client: The connection to the Security Extension, activated.
    ///   - output: Standard output.
    ///   - diagnose: Writes one line to standard error.
    ///   - confirm: Asks the user a yes-or-no question, such as ``TerminalPrompt/ask(_:)``. By default there's no
    ///     one to ask, so `import` needs `--yes`.
    ///   - readFile: Reads a file to import, or standard input for `-`.
    ///   - encode: Writes indicators and the collections they use as an indicator file:
    ///     ``IndicatorExchange/data(of:collections:)`` unless given.
    ///   - timeout: How long to wait for each answer: 10 seconds unless given.
    ///   - listTimeout: How long to wait for the set listed before acting on it: `timeout` unless given.
    ///   - packTimeout: How long to wait for an answer about a pack: 3 minutes unless given.
    public init(client: StreamClient, output: StreamOutput, diagnose: @escaping (String) -> Void,
                confirm: @escaping (String) -> Bool? = { _ in nil },
                readFile: @escaping (String) throws -> Data = IndicatorCommand.readImport,
                encode: @escaping ([Indicator], [IndicatorCollection]) throws -> Data
                    = IndicatorExchange.data(of:collections:),
                timeout: DispatchTimeInterval = .seconds(10), listTimeout: DispatchTimeInterval? = nil,
                packTimeout: DispatchTimeInterval = .seconds(180)) {
        self.client = client
        self.output = output
        self.diagnose = diagnose
        self.confirm = confirm
        self.readFile = readFile
        self.encode = encode
        self.timeout = timeout
        self.listTimeout = listTimeout ?? timeout
        self.packTimeout = packTimeout
    }

    /// Run one indicator command.
    ///
    /// - Parameters:
    ///   - invocation: The command.
    ///   - completion: Called once, on any thread: success, or why not.
    public func run(_ invocation: IndicatorInvocation,
                    completion: @escaping (Result<Void, CommandLineFailure>) -> Void) {
        switch invocation {
        case .list(.text):
            send(IndicatorRequest(.list), completion) { IndicatorTable.text($0.indicators, problems: $0.problems) }
        case .list(.json):
            send(IndicatorRequest(.list), completion) { [self] reply in try file(of: reply.indicators, from: reply) }
        case .show(let references):
            listing(completion) { [self] reply in
                let targets = try IndicatorLookup(indicators: reply.indicators).unique(references)
                completion(output.writeResult(Data(IndicatorTable.details(
                    targets, problems: reply.problems, defaults: reply.shipped,
                    collections: IndicatorSet(reply).collections).utf8)))
            }
        case .export(let references) where references.isEmpty:
            run(.list(format: .json), completion: completion)
        case .export(let references):
            listing(completion) { [self] reply in
                let targets = try IndicatorLookup(indicators: reply.indicators).unique(references)
                completion(output.writeResult(Data(try file(of: targets, from: reply).utf8)))
            }
        case .add(let name, let predicate, let severity):
            add(Indicator(name: name, description: "", symbol: "exclamationmark.magnifyingglass", color: .orange,
                          predicate: predicate, severity: severity), completion)
        case .edit(let edit): self.edit(edit, completion)
        case .importFile(let path, let replace, let confirmed):
            importFile(path, replacing: replace, confirmed: confirmed, completion)
        case .remove(let references):
            acting(on: references, completion) { [self] targets in
                send(IndicatorRequest(.remove, ids: targets.map(\.id)), completion) { reply in
                    "Removed \(IndicatorTable.names(targets)). \(Self.count(reply)) now.\n"
                }
            }
        case .enable(let references): turn(references, on: true, completion)
        case .disable(let references): turn(references, on: false, completion)
        case .test(let pack, let plan): completion(IndicatorTestRun.command(pack: pack, plan: plan, output: output))
        case .pack(.verify(let path)): completion(IndicatorPackVerifyCommand.run(path: path, output: output))
        case .pack(.install(let path, let confirmed)): installPack(path, confirmed: confirmed, completion)
        case .pack(.status(let json)): packStatus(json: json, completion)
        case .pack(.check(let json)): checkPack(json: json, completion)
        case .pack(.mode(let mode)):
            send(IndicatorRequest(.setPackMode, mode: mode), completion) { reply in
                "Indicator pack updates are set to \((reply.pack?.mode ?? mode).rawValue).\n"
            }
        }
    }

    /// `add`: refuse a name the set already has, so a name always finds one indicator, and a collection the Mac
    /// doesn't have (``checkCollections(of:by:refusal:)``), then add it.
    ///
    /// - Parameters:
    ///   - indicator: The indicator.
    ///   - completion: Called once, on any thread.
    private func add(_ indicator: Indicator, _ completion: @escaping (Result<Void, CommandLineFailure>) -> Void) {
        listing(completion) { [self] current in
            if let taken = IndicatorLookup(indicators: current.indicators).matches(indicator.name).first {
                throw CommandLineFailure(.dataError, """
                    An indicator is already named \(IndicatorTable.describe(taken)). Choose another name.
                    """)
            }
            try Self.checkCollections(of: indicator, by: current,
                                      refusal: "The Security Extension can't run the predicate.")
            send(IndicatorRequest(.add, indicators: [indicator]), completion) { reply in
                "Added \(IndicatorTable.describe(indicator)). \(Self.count(reply)) now.\n"
            }
        }
    }

    /// `enable` or `disable`: turn indicators on or off, saying which already were.
    ///
    /// - Parameters:
    ///   - references: Each indicator's ID or name.
    ///   - enabled: On or off.
    ///   - completion: Called once, on any thread.
    private func turn(_ references: [String], on enabled: Bool,
                      _ completion: @escaping (Result<Void, CommandLineFailure>) -> Void) {
        acting(on: references, completion) { [self] targets in
            let already = targets.filter { $0.isEnabled == enabled }
            let turned = targets.filter { $0.isEnabled != enabled }
            let state = enabled ? "on" : "off"
            send(IndicatorRequest(.setEnabled, ids: targets.map(\.id), enabled: enabled), completion) { reply in
                let sentences = [turned.isEmpty ? nil : "Turned \(state) \(IndicatorTable.names(turned)).",
                                 already.isEmpty ? nil : "Already \(state): \(IndicatorTable.names(already))."]
                return (sentences.compactMap { $0 } + ["\(Self.count(reply)) now."]).joined(separator: " ") + "\n"
            }
        }
    }

    /// Refuse indicators whose kind of rule the Security Extension that answered can't run.
    ///
    /// - Parameters:
    ///   - indicators: The indicators to send.
    ///   - reply: Its answer.
    /// - Throws: ``CommandLineFailure/olderSecurityExtension(since:)`` (69) for the first such kind.
    static func checkRuns(_ indicators: [Indicator], by reply: IndicatorReply) throws {
        if let kind = indicators.lazy.map(\.rule.kind).first(where: { !reply.runs($0) }) {
            throw CommandLineFailure.olderSecurityExtension(since: kind.since)
        }
    }

    /// Refuse an indicator whose predicates name collections that the Security Extension that answered can't expand:
    /// it's older than 3.4 and keeps none, the Mac has no collection of a name, or a use doesn't fit its collection,
    /// such as one of paths on a field that isn't a path. Its predicates' use of collections was checked as it was
    /// typed (``CommandLineParser/checkRuns(_:)``), but only the list says what the Mac's collections are.
    ///
    /// - Parameters:
    ///   - indicator: The indicator to send.
    ///   - reply: The set's answer.
    ///   - refusal: What a refusal starts with, such as "The edit can't be made."
    /// - Throws: ``CommandLineFailure/olderSecurityExtension(since:)`` (69) for one older than 3.4, and a
    ///   ``CommandLineFailure`` (65) saying why a use can't be expanded.
    static func checkCollections(of indicator: Indicator, by reply: IndicatorReply, refusal: String) throws {
        guard !indicator.rule.collectionNames.isEmpty else { return }
        guard reply.runsCollections else {
            throw CommandLineFailure.olderSecurityExtension(since: IndicatorCollections.since)
        }
        do throws(IndicatorCollections.UseProblem) {
            _ = try indicator.rule.expanded(with: IndicatorSet(reply).collections)
        } catch {
            throw CommandLineFailure(.dataError, "\(refusal) \(TerminalSafeText.text(error.description))")
        }
    }

    /// A file's bytes, at most ``IndicatorLimits/maxFileBytes``.
    ///
    /// - Parameters:
    ///   - path: The file, or `-` for standard input.
    ///   - use: What's done with it, for the message when it's too large, such as "imported".
    /// - Returns: How messages name it, such as “mine.json” or "Standard input", and its bytes.
    /// - Throws: ``CommandLineFailure``: 66 for a file that can't be read, 65 for one that's too large.
    func input(from path: String, for use: String) throws -> (name: String, data: Data) {
        let name = path == "-" ? "Standard input" : TerminalSafeText.quoted(path)
        let data: Data
        do {
            data = try readFile(path)
        } catch {
            throw CommandLineFailure.unreadable(name, because: error)
        }
        guard data.count <= IndicatorLimits.maxFileBytes else {
            throw CommandLineFailure(.dataError, """
                \(name) is larger than \(IndicatorLimits.maxFileBytes >> 20) MiB, so it wasn't \(use).
                """)
        }
        return (name, data)
    }

    /// Indicators as the indicator file `export` and `list --format json` write, with the collections they use from
    /// the Mac's (``IndicatorCollections/used(by:)``). Indicators that use none are written byte for byte as before
    /// collections, with no `collections` key.
    ///
    /// - Parameters:
    ///   - indicators: The indicators, in the set's order.
    ///   - reply: The set's answer, which has the Mac's collections.
    /// - Returns: The file, and a newline.
    /// - Throws: ``CommandLineFailure`` (70) when they can't be encoded, so nothing is written and the command fails
    ///   rather than leave an empty file.
    func file(of indicators: [Indicator], from reply: IndicatorReply) throws -> String {
        let collections = IndicatorSet(reply).collections.used(by: indicators)
        do {
            return String(decoding: try encode(indicators, collections), as: UTF8.self) + "\n"
        } catch {
            throw CommandLineFailure(.software, """
                The indicators couldn't be written as JSON: \(TerminalSafeText.text(error.localizedDescription))
                """)
        }
    }
}


// MARK: - Requests
extension IndicatorCommand {
    /// Send a request, and report its answer: the notice and the indicators it can't run on standard error, what
    /// `describe` says on standard output.
    ///
    /// The indicators it can't run are those the request brings, or turns on: one turned on that can't run never
    /// matches, and `stream --indicator` refuses it.
    ///
    /// - Parameters:
    ///   - request: The request.
    ///   - completion: Called once, on any thread: success, or why not.
    ///   - describe: What to write about a successful answer. What it throws ends the command, and nothing is
    ///     written.
    func send(_ request: IndicatorRequest, _ completion: @escaping (Result<Void, CommandLineFailure>) -> Void,
              describe: @escaping (IndicatorReply) throws -> String) {
        let wait = request.operation.bringsPack ? packTimeout : timeout
        client.send(request, timeout: wait) { [self] result in
            completion(answer(result, to: request.operation).flatMap { reply in
                let turnedOn = request.enabled == true ? request.ids : []
                let brought = Set(request.indicators.map(\.id) + turnedOn)
                for problem in reply.problems where brought.contains(problem.id) {
                    let name = reply.indicators.first { $0.id == problem.id }?.name ?? problem.id.uuidString
                    diagnose("""
                        macmonitor: The Security Extension can't run \(TerminalSafeText.quoted(name)), so it never \
                        matches. \(TerminalSafeText.text(problem.reason))
                        """)
                }
                do {
                    return output.writeResult(Data(try describe(reply).utf8))
                } catch {
                    return .failure(Self.failure(error))
                }
            })
        }
    }

    /// List the set, waiting as long as ``listTimeout``, then act on it.
    ///
    /// - Parameters:
    ///   - completion: Called once, on any thread, if listing or `body` fails.
    ///   - body: Acts on the set's answer. What it throws ends the command.
    func listing(_ completion: @escaping (Result<Void, CommandLineFailure>) -> Void,
                 then body: @escaping (IndicatorReply) throws -> Void) {
        client.send(IndicatorRequest(.list), timeout: listTimeout) { [self] result in
            do {
                try body(try answer(result, to: .list).get())
            } catch {
                completion(.failure(Self.failure(error)))
            }
        }
    }

    /// List the set, find the indicators named, then act on them.
    ///
    /// - Parameters:
    ///   - references: Each indicator's ID or name.
    ///   - completion: Called once, on any thread, if listing the set or finding them fails.
    ///   - body: Acts on the indicators, each once, in the order named.
    func acting(on references: [String], _ completion: @escaping (Result<Void, CommandLineFailure>) -> Void,
                then body: @escaping ([Indicator]) throws -> Void) {
        listing(completion) { reply in
            try body(try IndicatorLookup(indicators: reply.indicators).unique(references))
        }
    }

    /// An answer, or why there's none: the notice said, a refusal as its failure, and no answer at all as a Security
    /// Extension older than 3.1, or as a change that may have been made (``CommandLineFailure/indicators(_:to:)``).
    ///
    /// - Parameters:
    ///   - result: What the client got.
    ///   - operation: What the request asked.
    /// - Returns: The answer, or the failure.
    func answer(_ result: Result<IndicatorReply, CommandLineFailure>,
                to operation: IndicatorRequest.Operation) -> Result<IndicatorReply, CommandLineFailure> {
        switch result {
        case .failure(let failure):
            return .failure(.indicators(failure, to: operation))
        case .success(let reply):
            say(reply.notice)
            return CommandLineFailure.reply(reply).map { .failure($0) } ?? .success(reply)
        }
    }

    /// Say the Security Extension's notice about the set on standard error, unless it was just said.
    ///
    /// - Parameter notice: The notice, if the answer had one.
    func say(_ notice: String?) {
        guard let notice, saidNotice.withLock({ said in defer { said = notice }; return said != notice }) else {
            return
        }
        diagnose("macmonitor: \(TerminalSafeText.text(notice))")
    }

    /// The failure an error ends the command with: itself, if it's a ``CommandLineFailure``, else a bug (70).
    ///
    /// - Parameter error: What was thrown.
    /// - Returns: The failure.
    static func failure(_ error: Error) -> CommandLineFailure {
        error as? CommandLineFailure ?? CommandLineFailure(.software, "\(error)")
    }

    /// How many indicators the set has after an answer.
    ///
    /// - Parameter reply: The answer.
    /// - Returns: Such as "28 indicators".
    static func count(_ reply: IndicatorReply) -> String {
        String.counted(reply.indicators.count, "indicator")
    }

    /// Read a file to import (``FileInput/read(_:upTo:)``), at most one byte past ``IndicatorLimits/maxFileBytes``
    /// so a larger one is reported as too large.
    ///
    /// - Parameter path: The path, or `-`.
    /// - Returns: The bytes.
    /// - Throws: A `POSIXError`, or `CocoaError(.fileReadUnsupportedScheme)` for something that isn't a regular file.
    public static func readImport(_ path: String) throws -> Data {
        try FileInput.read(path, upTo: IndicatorLimits.maxFileBytes)
    }
}
