//
//  IndicatorCommand+Confirmation.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 11/8/26.
//

import Foundation


// MARK: - Asking first
/// `macmonitor indicators import` grows or replaces the set the Security Extension runs for Mac Monitor and every
/// stream, for every user, and `edit --file` changes an indicator in it as a file says, so before either does, it
/// lists the set, says what the change would do to it, Mac Monitor's own indicators it would remove, turn off or
/// replace among them, and the collections an import adds or replaces, and asks. A change to nothing isn't asked
/// about, unless the Security Extension has a notice about the set, which is said first. `--yes` skips the question.
/// Without a terminal to ask at, it's required.
extension IndicatorCommand {
    /// A change asked about first.
    struct PendingChange {
        /// The command, such as "indicators import", for the message when there's no one to ask.
        let command: String
        /// What it changes, such as "the indicators", for the message when there's no one to ask.
        var changing = "the indicators"
        /// The question, such as "Replace this Mac's indicators with the 3 from “mine.json”?"
        let question: String
        /// The collections it adds and replaces, by name, from the Mac's and the names of those it keeps as saved:
        /// none unless it's an import that carries some.
        var collections: (IndicatorCollections, [String]) -> (added: [String], replaced: [String]) = { _, _ in
            ([], [])
        }
        /// What the set becomes, from what it is now.
        let result: ([Indicator]) -> [Indicator]

        /// `indicators import`: the set becomes a file's indicators, or (without `--replace`) gains them, each
        /// replacing the indicator with its identity. The collections it carries are added, each replacing the
        /// Mac's of its name.
        ///
        /// - Parameters:
        ///   - contents: The file's indicators and collections.
        ///   - source: Where they came from, such as “mine.json” or "standard input".
        ///   - replacing: Make the set exactly its indicators, rather than add them to it.
        /// - Returns: The change.
        static func importing(_ contents: IndicatorExchange.Contents, from source: String,
                              replacing: Bool) -> PendingChange {
            let imported = contents.indicators
            let count = String.counted(imported.count, "indicator")
            let question = replacing ? "Replace this Mac's indicators with the \(count) from \(source)?"
                : imported.isEmpty ? """
                    Add the \(String.counted(contents.collections.count, "collection")) from \(source) to this Mac's \
                    collections? Each replaces the collection with its name.
                    """
                : "Add the \(count) from \(source) to this Mac's indicators? Each replaces the indicator with its ID."
            return PendingChange(command: "indicators import", question: question,
                                 collections: contents.collectionChanges(to:unreadable:)) { current in
                replacing ? imported : IndicatorExchange.merge(imported, into: current).indicators
            }
        }

        /// `indicators edit --file`: one indicator takes the fields the file changes. A change to its rule is named as
        /// the answer names it (``IndicatorCommand/ruleChange(from:to:)``), so a change of kind is said.
        ///
        /// - Parameters:
        ///   - target: The indicator, as the set has it.
        ///   - edited: It, edited.
        ///   - fields: The fields the edit changes, in ``Indicator/EditableField/allCases`` order.
        ///   - source: Where they came from, such as “one.json” or "standard input".
        /// - Returns: The change.
        static func editing(_ target: Indicator, to edited: Indicator, fields: [Indicator.EditableField],
                            from source: String) -> PendingChange {
            let names = fields.map { field in
                field == .predicate ? IndicatorCommand.ruleChange(from: target, to: edited) : field.rawValue
            }
            let listed = names.count > 1 ? names.dropLast().joined(separator: ", ") + " and " + (names.last ?? "")
                : names.joined()
            return PendingChange(command: "indicators edit", changing: "the indicator", question: """
                Change \(TerminalSafeText.quoted(target.name))'s \(listed) from \(source)?
                """) { current in
                current.map { indicator in
                    guard indicator.id == edited.id else { return indicator }
                    var indicator = indicator
                    indicator.take(fields, from: edited)
                    return indicator
                }
            }
        }
    }

    /// Waits for answers, off the connection's queue: a person can take a while.
    static let askingQueue = DispatchQueue(label: "com.swiftlydetecting.agent.cli.indicators.confirm")

    /// Who a change reaches, and the question.
    static let reach = "Mac Monitor and every stream apply it right away, for every user. Continue?"

    /// Ask about a change, then make it.
    ///
    /// - Parameters:
    ///   - change: The change.
    ///   - send: Makes the change, given the set the question was worked out from.
    ///   - completion: Called once, on any thread, if the change isn't made: the set couldn't be listed, the answer
    ///     was no (exit 1), or there was no one to ask (exit 64).
    func ask(about change: PendingChange, then send: @escaping (IndicatorReply) -> Void,
             otherwise completion: @escaping (Result<Void, CommandLineFailure>) -> Void) {
        listing(completion) { [self] reply in
            let effect = IndicatorSetChange(from: reply.indicators, to: change.result(reply.indicators),
                                            shipped: Set(reply.shipped.keys),
                                            collections: IndicatorSet(reply).available)
            let collections = change.collections(IndicatorSet(reply).collections, reply.unreadableCollections ?? [])
            let collectionLine = Self.collectionLine(added: collections.added, replaced: collections.replaced)
            /// A notice means the set applied isn't the one saved, so the change matters whatever the numbers say.
            if effect.isEmpty && collectionLine == nil && reply.notice == nil { return send(reply) }
            let question = [change.question, effect.isEmpty ? nil : effect.description, collectionLine, Self.reach]
                .compactMap { $0 }
            Self.askingQueue.async { [self] in
                switch confirm(question.joined(separator: "\n")) {
                case true?: send(reply)
                case false?: completion(.failure(.declined))
                case nil: completion(.failure(.unconfirmed(change.command, changing: change.changing)))
                }
            }
        }
    }

    /// What an import does to the Mac's collections, for its question, or `nil` when it adds and replaces none.
    ///
    /// - Parameters:
    ///   - added: The names of the collections it adds, without `$`.
    ///   - replaced: The names of the Mac's it replaces, which have other entries, without `$`.
    /// - Returns: Such as "It adds the collection $a and replaces $p. Replacing it changes what every indicator that
    ///   uses it finds.", escaped for a terminal.
    static func collectionLine(added: [String], replaced: [String]) -> String? {
        guard let sentence = IndicatorExchange.collectionSentence(added: added, replaced: replaced,
                                                                  verbs: ("adds", "replaces")) else { return nil }
        let one = replaced.count == 1
        let replacing = replaced.isEmpty ? "" : " Replacing \(one ? "it" : "them") changes what every indicator that "
            + "uses \(one ? "it" : "them") finds."
        return TerminalSafeText.text(sentence + replacing)
    }
}


// MARK: - What a change does
/// What a change does to the Mac's indicators, indicator by indicator (by identity), for the question
/// `indicators import` asks: how many it adds, removes and changes, and which of Mac Monitor's own it removes, turns
/// off or replaces with another rule.
struct IndicatorSetChange: Equatable, CustomStringConvertible {
    /// Indicators with identities the set doesn't have.
    let added: Int
    /// Indicators the set loses.
    let removed: Int
    /// Indicators whose identity stays and something else changes.
    let changed: Int
    /// How many indicators the set has now.
    let before: Int
    /// How many it has after.
    let after: Int
    /// The names of Mac Monitor's own indicators it removes.
    let shippedRemoved: [String]
    /// The names of Mac Monitor's own indicators it turns off.
    let shippedTurnedOff: [String]
    /// The names of Mac Monitor's own indicators whose rule it changes.
    let shippedReplaced: [String]

    /// How many names a sentence lists before "and 3 more".
    static let namesListed = 3

    /// - Parameters:
    ///   - current: The set now.
    ///   - next: The set after the change.
    ///   - shipped: The identities of Mac Monitor's own indicators.
    ///   - collections: The collections the set now can name, so an indicator whose rule is only written another way,
    ///     by a pack that moves its values into a collection, isn't counted as changed.
    ///   - nextCollections: The collections the set after the change can name, or `nil` for the same.
    init(from current: [Indicator], to next: [Indicator], shipped: Set<UUID> = Set(Indicator.defaults.map(\.id)),
         collections: IndicatorCollections = IndicatorCollections(), nextCollections: IndicatorCollections? = nil) {
        let nextByID = Dictionary(next.map { ($0.id, $0) }) { _, last in last }
        let currentIDs = Set(current.map(\.id))
        let afterCollections = nextCollections ?? collections
        added = Set(next.map(\.id)).subtracting(currentIDs).count
        removed = current.filter { nextByID[$0.id] == nil }.count
        let spelled = { (next: Indicator, old: Indicator) in
            next.isEqual(ignoringRuleSpelling: old, using: afterCollections, and: collections)
        }
        changed = current.filter { indicator in nextByID[indicator.id].map { !spelled($0, indicator) } ?? false }.count
        before = current.count
        after = next.count
        let own = current.filter { shipped.contains($0.id) }
        shippedRemoved = own.filter { nextByID[$0.id] == nil }.map(\.name)
        shippedTurnedOff = own.filter { $0.isEnabled && nextByID[$0.id]?.isEnabled == false }.map(\.name)
        shippedReplaced = own.filter { indicator in
            nextByID[indicator.id].map {
                !$0.hasSameRule(as: indicator, using: afterCollections, and: collections)
            } ?? false
        }.map(\.name)
    }

    /// Does the change change nothing?
    var isEmpty: Bool {
        added == 0 && removed == 0 && changed == 0
    }

    /// Such as "It adds 1 indicator, removes 27 and changes 0: 27 indicators now, 1 after." and, on the next line,
    /// what it does to Mac Monitor's own: "Of Mac Monitor's own indicators, it removes 27 (“A”, “B”, “C” and 24 more)."
    var description: String {
        let counts = "It adds \(String.counted(added, "indicator")), removes \(removed) and changes \(changed): "
            + "\(String.counted(before, "indicator")) now, \(after) after."
        let parts = [("removes", shippedRemoved), ("turns off", shippedTurnedOff), ("replaces", shippedReplaced)]
            .filter { !$0.1.isEmpty }.map { "\($0.0) \($0.1.count) (\(Self.listing($0.1)))" }
        guard let last = parts.last else { return counts }
        let own = parts.count == 1 ? last : parts.dropLast().joined(separator: ", ") + " and " + last
        return counts + "\nOf Mac Monitor's own indicators, it \(own)."
    }

    /// Names in a sentence, each quoted and escaped, the first few only.
    ///
    /// - Parameter names: The names.
    /// - Returns: Such as “A”, “B”, “C” and 24 more.
    static func listing(_ names: [String]) -> String {
        let quoted = names.prefix(namesListed).map(TerminalSafeText.quoted)
        let rest = names.count - quoted.count
        if rest > 0 { return quoted.joined(separator: ", ") + " and \(rest) more" }
        guard quoted.count > 1, let last = quoted.last else { return quoted.joined() }
        return quoted.dropLast().joined(separator: ", ") + " and " + last
    }
}
