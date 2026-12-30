//
//  IndicatorExchange+Collections.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - A file's indicators and collections
public extension IndicatorExchange {
    /// What a file of indicators holds: its indicators, and the collections they name when it carries them, which an
    /// import adds to the Mac's, or puts in place of those with their names, in the same change.
    struct Contents: Equatable {
        /// The indicators, in the file's order.
        public var indicators: [Indicator]
        /// The collections the file carries, each name once and each one checked as the Security Extension checks
        /// one.
        public var collections: IndicatorCollections

        /// - Parameters:
        ///   - indicators: The indicators, in order.
        ///   - collections: The collections, if any.
        public init(indicators: [Indicator], collections: IndicatorCollections = IndicatorCollections()) {
            (self.indicators, self.collections) = (indicators, collections)
        }
    }

    /// - Parameter data: A file of indicators: Export's, a bare array of indicators or one indicator alone.
    /// - Returns: Its indicators, in its order, and its collections.
    /// - Throws: ``ImportError`` when it isn't JSON of indicators, is another format, is a newer version, has a
    ///   collection that can't be used or two with one name, or has neither indicators nor collections.
    static func contents(from data: Data) throws -> Contents {
        let object = try checkedJSON(data)
        let decoder = JSONDecoder()
        var contents = Contents(indicators: [])
        var collections: [IndicatorCollection] = []
        if isFile(object) {
            let file = try decoded { try decoder.decode(File.self, from: data) }
            (contents.indicators, collections) = (file.indicators, file.collections ?? [])
        } else if object is [Any] {
            contents.indicators = try decoded { try decoder.decode([Indicator].self, from: data) }
        } else {
            contents.indicators = try decoded { [try decoder.decode(Indicator.self, from: data)] }
        }
        do throws(IndicatorCollections.Problem) {
            contents.collections = try IndicatorCollections(collections)
        } catch {
            throw ImportError(message: error.description)
        }
        if let problem = contents.collections.problem { throw ImportError(message: problem) }
        guard !contents.indicators.isEmpty || !contents.collections.isEmpty else {
            throw ImportError(message: "The file has no indicators.")
        }
        return contents
    }
}


// MARK: - Importing
public extension IndicatorExchange.Contents {
    /// What importing it does to a Mac's collections, by name, each list in name order: the collections it adds,
    /// and those the Mac has with other entries, or keeps as saved because it can't read them, which it replaces.
    /// One the Mac has as it is changes nothing.
    ///
    /// - Parameters:
    ///   - mac: The Mac's collections.
    ///   - unreadable: The names of the Mac's saved collections it can't read
    ///     (``IndicatorReply/unreadableCollections``).
    /// - Returns: The names added and replaced.
    func collectionChanges(to mac: IndicatorCollections,
                           unreadable: [String] = []) -> (added: [String], replaced: [String]) {
        let kept = Set(unreadable)
        let names = collections.all.map(\.name)
        let replaced = collections.all.filter { mac[$0.name]?.isIdentical(to: $0) == false || kept.contains($0.name) }
        return (names.filter { mac[$0] == nil && !kept.contains($0) }, replaced.map(\.name))
    }

    /// Does it need a Security Extension that keeps collections (``IndicatorCollections/since``)? It does when it
    /// carries some, or an indicator's predicates name one.
    var usesCollections: Bool {
        !collections.isEmpty || indicators.contains { !$0.rule.collectionNames.isEmpty }
    }

    /// The one request that imports it. Its indicators are merged in as ``IndicatorRequest/Operation/add`` merges
    /// them, or with `replacingIndicators` become the set. The collections it carries are set in the same change
    /// (``IndicatorRequest/Operation/setCollections``). A file without collections is the `add` or `replace` every
    /// Security Extension from 3.1 takes.
    ///
    /// - Parameters:
    ///   - replacingIndicators: Make the set exactly its indicators, rather than merge them in?
    ///   - replacingCollections: Replace the Mac's collections of the same names that differ, rather than refuse?
    /// - Returns: The request.
    func request(replacingIndicators: Bool = false, replacingCollections: Bool) -> IndicatorRequest {
        let operation: IndicatorRequest.Operation = replacingIndicators ? .replace
            : collections.isEmpty ? .add : .setCollections
        return IndicatorRequest(operation, indicators: indicators, collections: collections.all,
                                replacesCollections: replacingCollections && !collections.isEmpty)
    }

    /// Why a Security Extension can't import it, or `nil` when it can: one older than the release that first runs
    /// each kind of rule it has (``Indicator/Rule/Kind/since``), and older than 3.4 when it carries collections or
    /// an indicator names one. It would refuse the request as if Mac Monitor were the older one.
    ///
    /// - Parameter release: The release whose rules the Security Extension runs.
    /// - Returns: The reason, naming what it can't run.
    func refusal(by release: ReleaseVersion) -> String? {
        let kinds = Set(indicators.map(\.rule.kind))
        var needs = [(Indicator.Rule.Kind.sequence, "sequences"), (.threshold, "thresholds")]
            .filter { kinds.contains($0.0) }.map { (since: $0.0.since, what: $0.1) }
        if usesCollections {
            needs.append((IndicatorCollections.since, "collections"))
        }
        needs.removeAll { $0.since <= release }
        guard let newest = needs.map(\.since).max() else { return nil }
        return IndicatorEngine.olderNotice(than: newest, running: "the file's "
                                           + SavedIndicatorSet.listed(needs.map(\.what)), to: "import it")
    }

    /// What Import asks before it replaces collections the Mac has with other entries, or keeps as saved, which
    /// changes what every indicator that uses them finds, or `nil` when it replaces none.
    ///
    /// - Parameters:
    ///   - mac: The Mac's collections.
    ///   - unreadable: The names of the Mac's saved collections it can't read.
    /// - Returns: The question, and what it means, naming each collection.
    func replacementQuestion(for mac: IndicatorCollections,
                             unreadable: [String] = []) -> (title: String, message: String)? {
        let replaced = collectionChanges(to: mac, unreadable: unreadable).replaced.map { "$" + $0 }
        guard let first = replaced.first else { return nil }
        let one = replaced.count == 1
        return (one ? "Replace the collection \(first)?" : "Replace \(replaced.count) collections?",
                "This Mac already has \(SavedIndicatorSet.listed(replaced)) with other entries. Replacing "
                + "\(one ? "it" : "them") changes what every indicator that uses \(one ? "it" : "them") finds, for "
                + "every user of this Mac.")
    }

    /// What importing it into a Mac's set does, worked out before it's sent: how many indicators it adds and
    /// replaces (``IndicatorExchange/merge(_:into:)``), and the collections it adds and replaces
    /// (``collectionChanges(to:unreadable:)``).
    ///
    /// - Parameters:
    ///   - mac: The Mac's indicators and collections.
    ///   - unreadable: The names of the Mac's saved collections it can't read.
    /// - Returns: What it does.
    func outcome(into mac: IndicatorSet, unreadable: [String] = []) -> IndicatorExchange.ImportOutcome {
        let merged = IndicatorExchange.merge(indicators, into: mac.indicators)
        let changes = collectionChanges(to: mac.collections, unreadable: unreadable)
        return IndicatorExchange.ImportOutcome(added: merged.added, replaced: merged.replaced,
                                               collections: collections.count, collectionsAdded: changes.added,
                                               collectionsReplaced: changes.replaced)
    }
}


// MARK: - What an import did
public extension IndicatorExchange {
    /// What an import did, as Settings says it once the Security Extension took it.
    struct ImportOutcome: Equatable {
        /// How many indicators it added, and how many replaced one with their identity.
        public let added: Int, replaced: Int
        /// How many collections the file had, and the names of those it added and replaced, without `$`.
        public let collections: Int, collectionsAdded: [String], collectionsReplaced: [String]

        /// "Imported 3 indicators", or for a file of collections alone, "Imported 1 collection".
        public var title: String {
            let indicators = added + replaced
            return indicators == 0 && collections > 0
                ? "Imported \(collections) \(collections == 1 ? "collection" : "collections")"
                : "Imported \(indicators) \(indicators == 1 ? "indicator" : "indicators")"
        }

        /// How many it added and replaced, for every user of this Mac, the collections it added and replaced, and
        /// that an indicator the Security Extension can't run is marked. A file of collections alone says only what
        /// it did to them.
        public var message: String {
            let hasIndicators = added + replaced > 0 || collections == 0
            let sentences = [hasIndicators ? "\(added) added, \(replaced) replaced, for every user of this Mac." : nil,
                             collectionSentence,
                             hasIndicators ? "One the Security Extension can't run is marked, and never found until "
                                + "it's fixed." : nil]
            return sentences.compactMap { $0 }.joined(separator: " ")
        }

        /// The collections it added and replaced, or that the Mac had them as they are, or `nil` for a file without
        /// any.
        private var collectionSentence: String? {
            if let changes = IndicatorExchange.collectionSentence(added: collectionsAdded,
                                                                  replaced: collectionsReplaced) {
                return changes
            }
            guard collections > 0 else { return nil }
            return collections == 1 ? "This Mac already had it as it is." : "This Mac already had them as they are."
        }
    }

    /// What a change does to a Mac's collections, in a sentence, as an import says it did, or `macmonitor indicators
    /// import` says it will.
    ///
    /// - Parameters:
    ///   - added: The names of the collections it adds, without `$`.
    ///   - replaced: The names of those it puts in place of the Mac's, without `$`.
    ///   - verbs: How it says adding and replacing: "added" and "replaced" unless given.
    /// - Returns: Such as "It added the collection $a and replaced $b.", or `nil` when it adds and replaces none.
    static func collectionSentence(added: [String], replaced: [String],
                                   verbs: (add: String, replace: String) = ("added", "replaced")) -> String? {
        /// "the collection $a", or "the collections $a and $b".
        func collections(_ names: [String]) -> String {
            (names.count == 1 ? "the collection " : "the collections ") + SavedIndicatorSet.listed(names)
        }
        let added = added.map { "$" + $0 }, replaced = replaced.map { "$" + $0 }
        let replacedText = added.isEmpty ? collections(replaced) : SavedIndicatorSet.listed(replaced)
        let changes = [added.isEmpty ? nil : verbs.add + " " + collections(added),
                       replaced.isEmpty ? nil : verbs.replace + " " + replacedText].compactMap { $0 }
        return changes.isEmpty ? nil : "It " + changes.joined(separator: " and ") + "."
    }
}
