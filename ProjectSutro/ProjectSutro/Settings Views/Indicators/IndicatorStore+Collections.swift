//
//  IndicatorStore+Collections.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation
import SutroESFramework


// MARK: - Collections
/// The Mac's collections, as Settings changes them: each change is a request to the Security Extension, which keeps
/// them with the indicators (``IndicatorEngine/change(_:from:completion:)``).
extension IndicatorStore {
    /// Does the Security Extension keep collections? One older than 3.4 doesn't, so the Collections page and an
    /// import that brings them say to update it.
    var runsCollections: Bool { engine.runsCollections }

    /// The names of the saved collections the Security Extension can't read, kept as they were saved, in name order
    /// (``IndicatorEngine/unreadableCollections``): what the Collections page lists so each can be removed
    /// (``deleteUnreadableCollection(named:completion:)``), and what an import of a collection with one of these
    /// names asks before replacing.
    var unreadableCollections: [String] { engine.unreadableCollections }

    /// What Import asks before it replaces collections the Mac has with other entries, or keeps as saved because the
    /// Security Extension can't read them (``IndicatorExchange/Contents/replacementQuestion(for:unreadable:)``).
    ///
    /// - Parameter contents: The file's indicators and collections.
    /// - Returns: The question and what it means, or `nil` when the import replaces none.
    func replacementQuestion(importing contents: IndicatorExchange.Contents) -> (title: String, message: String)? {
        contents.replacementQuestion(for: collections, unreadable: unreadableCollections)
    }

    /// - Parameter name: A collection's name, without `$`.
    /// - Returns: The indicators that use it, in Settings' order, which a delete and a rename wait for.
    func users(of name: String) -> [Indicator] {
        set.users(of: name)
    }

    /// - Parameter name: A collection's name, without `$`.
    /// - Returns: How many indicators use it, as its "Used by" says.
    func useCount(of name: String) -> Int {
        collectionUseCounts[name] ?? 0
    }

    /// Keep a collection as its sheet left it: a new one added, an edited one in place of the Mac's, and a renamed
    /// one under its new name in place of the one it was.
    ///
    /// - Parameters:
    ///   - collection: The collection, new or changed.
    ///   - original: The collection as the sheet opened it, or `nil` for a new one.
    ///   - completion: Called with the reply, or `nil` when there was none or nothing was sent. A refusal is also
    ///     ``IndicatorEngine/failure``.
    func saveCollection(_ collection: IndicatorCollection, from original: IndicatorCollection?,
                        completion: ((IndicatorReply?) -> Void)? = nil) {
        engine.change(collection, from: original, completion: completion)
    }

    /// Remove a collection from the Mac's. One an indicator uses is refused, naming them.
    ///
    /// - Parameters:
    ///   - collection: The collection.
    ///   - completion: Called with the reply, or `nil` when there was none or nothing was sent. A refusal is also
    ///     ``IndicatorEngine/failure``.
    func deleteCollection(_ collection: IndicatorCollection, completion: ((IndicatorReply?) -> Void)? = nil) {
        deleteUnreadableCollection(named: collection.name, completion: completion)
    }

    /// Remove a collection from the Mac's by its name, one the Security Extension can't read included. One something
    /// uses is refused, naming them.
    ///
    /// - Parameters:
    ///   - name: Its name, without `$`.
    ///   - completion: Called with the reply, or `nil` when there was none or nothing was sent. A refusal is also
    ///     ``IndicatorEngine/failure``.
    func deleteUnreadableCollection(named name: String, completion: ((IndicatorReply?) -> Void)? = nil) {
        engine.removeCollection(named: name, completion: completion)
    }

    /// Import a file's indicators and collections in one request
    /// (``IndicatorEngine/importContents(_:replacing:completion:)``): an indicator with an identity already there
    /// replaces it, in its place, and the rest go at the end, and each collection is added, or replaces the Mac's of
    /// its name when `replacing` says to. A refusal is the import's to report: the reply also sets
    /// ``IndicatorEngine/failure``, which is cleared, so Settings shows one alert for it.
    ///
    /// - Parameters:
    ///   - contents: The file's indicators and collections.
    ///   - replacing: Replace the Mac's collections of the same names that differ, as the import's question asked?
    ///   - completion: What the import did, or why the Security Extension refused it.
    func importContents(_ contents: IndicatorExchange.Contents, replacing: Bool,
                        completion: @escaping (Result<IndicatorExchange.ImportOutcome, Error>) -> Void) {
        let outcome = contents.outcome(into: engine.indicatorSet, unreadable: engine.unreadableCollections)
        engine.importContents(contents, replacing: replacing) { [engine = self.engine] reply in
            guard let reply, reply.status == .ok else {
                let reason = reply?.failure ?? engine.failure ?? IndicatorEngine.updateNotice
                engine.failure = nil
                return completion(.failure(IndicatorExchange.ImportError(message: reason)))
            }
            completion(.success(outcome))
        }
    }
}
