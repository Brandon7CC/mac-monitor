//
//  IndicatorEngine+Collections.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - What the Security Extension runs
public extension IndicatorEngine {
    /// The release Mac Monitor goes by: the Security Extension's, once it answers, and this build's until then, when
    /// nothing can change anyway (``canChangeIndicators``).
    private var release: ReleaseVersion { sensorRelease ?? Indicator.engineVersion }

    /// Does the Security Extension run a kind of rule? One that can't refuses it as if Mac Monitor were the older one.
    ///
    /// - Parameter kind: The kind of rule.
    /// - Returns: Whether it runs rules of that kind.
    func runs(_ kind: Indicator.Rule.Kind) -> Bool {
        release >= kind.since
    }

    /// Does the Security Extension keep collections? One older than 3.4 doesn't.
    var runsCollections: Bool {
        release >= IndicatorCollections.since
    }

    /// Why the Security Extension can't take what only a newer one runs, as Settings says it.
    ///
    /// - Parameters:
    ///   - release: The first release that runs it.
    ///   - what: What it is, in the plural, such as "thresholds" or "thresholds and collections".
    ///   - purpose: What updating it lets Mac Monitor do, such as "import it": "use them" unless given.
    /// - Returns: The sentences.
    static func olderNotice(than release: ReleaseVersion, running what: String, to purpose: String = "use them")
        -> String {
        "The Security Extension is older than \(release.major).\(release.minor), so it can't run \(what). Update the "
            + "Security Extension to \(purpose)."
    }
}


// MARK: - Changing collections
public extension IndicatorEngine {
    /// Add collections, or put each in place of the one with its name, and merge indicators in with them as ``add``
    /// does, in one change (``IndicatorRequest/Operation/setCollections``): an import that brings collections, or a
    /// collection saved. A collection with the name of a different one is refused unless `replacing` says to replace
    /// it.
    ///
    /// - Parameters:
    ///   - collections: The collections.
    ///   - indicators: The indicators that come with them, if any.
    ///   - replacing: Replace a collection of the same name that differs, rather than refuse the change?
    ///   - completion: Called with the reply, or `nil` when there was none or nothing was sent.
    func setCollections(_ collections: [IndicatorCollection], indicators: [Indicator] = [], replacing: Bool = false,
                        completion: ((IndicatorReply?) -> Void)? = nil) {
        sendCollections(IndicatorRequest(.setCollections, indicators: indicators, collections: collections,
                                         replacesCollections: replacing), completion: completion)
    }

    /// Make the Mac's collections have one as the collection's sheet left it. A new one is added, and refused when
    /// another has its name. One edited under its name replaces the Mac's. One renamed is added under its new name
    /// and the one it was removed, in one request, so a refusal changes nothing (``IndicatorRequest/collection``).
    /// Renaming one an indicator uses isn't offered, so it's refused here before anything is sent, as the Security
    /// Extension would refuse it.
    ///
    /// - Parameters:
    ///   - collection: The collection as edited.
    ///   - original: The collection as the sheet opened it, or `nil` for a new one.
    ///   - completion: Called with the reply, or `nil` when there was none or nothing was sent.
    func change(_ collection: IndicatorCollection, from original: IndicatorCollection?,
                completion: ((IndicatorReply?) -> Void)? = nil) {
        guard let original, original.name != collection.name else {
            return setCollections([collection], replacing: original != nil, completion: completion)
        }
        let users = indicatorSet.users(of: original.name).map { "“\($0.name)”" }
        guard users.isEmpty else {
            failure = SavedIndicatorSet.usedProblem(users, use: original.name, change: "renamed").description
            completion?(nil)
            return
        }
        sendCollections(IndicatorRequest(.setCollections, collections: [collection], collection: original.name),
                        completion: completion)
    }

    /// Why the Security Extension can't import a file, or `nil` when it can
    /// (``IndicatorExchange/Contents/refusal(by:)``).
    ///
    /// - Parameter contents: The file's indicators and collections.
    /// - Returns: The reason, naming what it can't run.
    func refusal(importing contents: IndicatorExchange.Contents) -> String? {
        contents.refusal(by: release)
    }

    /// Import a file's indicators and collections in one change
    /// (``IndicatorExchange/Contents/request(replacingIndicators:replacingCollections:)``). One without collections
    /// is an ``add``, which every Security Extension from 3.1 takes, and one with them sets them with its indicators
    /// (``setCollections``), as `macmonitor indicators import` does.
    ///
    /// - Parameters:
    ///   - contents: The file's indicators and collections.
    ///   - replacing: Replace a collection of the same name that differs, rather than refuse the import?
    ///   - completion: Called with the reply, or `nil` when there was none or nothing was sent.
    func importContents(_ contents: IndicatorExchange.Contents, replacing: Bool,
                        completion: ((IndicatorReply?) -> Void)? = nil) {
        let request = contents.request(replacingCollections: replacing)
        guard request.operation == .add else { return sendCollections(request, completion: completion) }
        send(request, completion: completion)
    }

    /// Remove a collection (``IndicatorRequest/Operation/removeCollection``). One an indicator uses is refused, with
    /// the indicators that use it.
    ///
    /// - Parameters:
    ///   - name: Its name, without `$`.
    ///   - completion: Called with the reply, or `nil` when there was none or nothing was sent.
    func removeCollection(named name: String, completion: ((IndicatorReply?) -> Void)? = nil) {
        sendCollections(IndicatorRequest(.removeCollection, collection: name), completion: completion)
    }

    /// Send a change to the collections, unless the Security Extension is too old to keep them: then ``failure``
    /// says so, and nothing is sent, since it would answer that it doesn't know the request.
    ///
    /// - Parameters:
    ///   - request: The change.
    ///   - completion: Called with the reply, or `nil` when there was none or nothing was sent.
    private func sendCollections(_ request: IndicatorRequest, completion: ((IndicatorReply?) -> Void)?) {
        guard runsCollections else {
            failure = Self.olderNotice(than: IndicatorCollections.since, running: "collections")
            completion?(nil)
            return
        }
        send(request, completion: completion)
    }
}
