//
//  IndicatorCommand+Import.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - Importing
/// `macmonitor indicators import`: read an indicator file, with the collections it carries, and send them in one
/// request (``IndicatorExchange/Contents/request(replacingIndicators:replacingCollections:)``), so they're taken
/// together or not at all. A file without collections is the `add` or `replace` it always was.
///
/// A file with a kind of rule or a collection only some Security Extensions run lists the set first, and is refused
/// before anything is sent when the one that answers is too old (69). The question says the collections it adds and
/// replaces. One the Mac has with other entries is replaced only once someone said yes, or gave `--yes`: the
/// Security Extension refuses it otherwise.
extension IndicatorCommand {
    /// Run `indicators import`: read the file, then ask first unless `--yes`, then send it.
    ///
    /// - Parameters:
    ///   - path: The file, or `-` for standard input.
    ///   - replace: Make the set exactly the file's indicators, rather than add them to it.
    ///   - confirmed: Go ahead without asking.
    ///   - completion: Called once, on any thread.
    func importFile(_ path: String, replacing replace: Bool, confirmed: Bool,
                    _ completion: @escaping (Result<Void, CommandLineFailure>) -> Void) {
        let contents: IndicatorExchange.Contents
        do {
            contents = try importContents(from: path, replacing: replace)
        } catch {
            return completion(.failure(Self.failure(error)))
        }
        let source = path == "-" ? "standard input" : TerminalSafeText.quoted(path)
        /// Sends it. `listed` is the set the question was worked out from, when it was: a collection it would replace,
        /// one the Mac has with other entries or keeps as saved, was in the question, so the answer said yes to
        /// replacing it.
        let send = { [self] (listed: IndicatorReply?) in
            let before = listed.map { IndicatorSet($0).collections }
            let unreadable = listed?.unreadableCollections ?? []
            let replaces = confirmed || before.map {
                !contents.collectionChanges(to: $0, unreadable: unreadable).replaced.isEmpty
            } ?? false
            let request = contents.request(replacingIndicators: replace, replacingCollections: replaces)
            self.send(request, completion) { reply in
                Self.imported(contents, replacing: replace, into: reply, before: before, unreadable: unreadable)
            }
        }
        let proceed = { [self] (listed: IndicatorReply?) in
            guard !confirmed else { return send(listed) }
            ask(about: .importing(contents, from: source, replacing: replace), then: { send($0) },
                otherwise: completion)
        }
        guard contents.usesCollections || contents.indicators.contains(where: { $0.rule.kind != .event }) else {
            return proceed(nil)
        }
        listing(completion) { reply in
            try Self.checkRuns(contents.indicators, by: reply)
            guard !contents.usesCollections || reply.runsCollections else {
                throw CommandLineFailure.olderSecurityExtension(since: IndicatorCollections.since)
            }
            proceed(reply)
        }
    }

    /// A file's indicators and collections, for an import.
    ///
    /// - Parameters:
    ///   - path: The file, or `-` for standard input.
    ///   - replace: Make the set exactly the file's indicators? A file of collections alone would leave none.
    /// - Returns: The indicators, in the file's order, and its collections.
    /// - Throws: ``CommandLineFailure``: 66 for a file that can't be read, 65 for one that's too large or isn't
    ///   indicators, or has no indicators for `--replace`.
    func importContents(from path: String, replacing replace: Bool) throws -> IndicatorExchange.Contents {
        let (name, data) = try input(from: path, for: "imported")
        do {
            let contents = try IndicatorExchange.contents(from: data)
            guard !replace || !contents.indicators.isEmpty else {
                throw IndicatorExchange.ImportError(message: "The file has no indicators.")
            }
            return contents
        } catch {
            let reason = (error as? IndicatorExchange.ImportError)?.message ?? "\(error)"
            throw CommandLineFailure(.dataError, "\(name) couldn't be imported. \(TerminalSafeText.text(reason))")
        }
    }

    /// What an import did, for its answer. A file without collections says it as it always has. One with them says
    /// the collections it added and replaced too.
    ///
    /// - Parameters:
    ///   - contents: The file's indicators and collections.
    ///   - replace: Did it make the set exactly the file's indicators?
    ///   - reply: The Security Extension's answer.
    ///   - before: The Mac's collections before, when the set was listed first.
    ///   - unreadable: The names of the saved collections the Security Extension couldn't read before.
    /// - Returns: The answer's text, ending in a newline.
    static func imported(_ contents: IndicatorExchange.Contents, replacing replace: Bool, into reply: IndicatorReply,
                         before: IndicatorCollections?, unreadable: [String] = []) -> String {
        let count = Self.count(reply)
        let collectionsOnly = contents.indicators.isEmpty
        guard reply.changed else {
            return collectionsOnly ? "This Mac already had the file's collections.\n"
                : "This Mac's indicators already had the file's: \(count) now.\n"
        }
        let collections = before.map { contents.collectionChanges(to: $0, unreadable: unreadable) }.flatMap { changes in
            IndicatorExchange.collectionSentence(added: changes.added, replaced: changes.replaced)
        }
        let sentence = replace ? "Replaced this Mac's indicators with the file's: \(count) now."
            : collectionsOnly ? "Imported the file's collections."
            : "Added the file's indicators to this Mac's: \(count) now."
        return [sentence, collections.map(TerminalSafeText.text)].compactMap { $0 }.joined(separator: " ") + "\n"
    }
}
