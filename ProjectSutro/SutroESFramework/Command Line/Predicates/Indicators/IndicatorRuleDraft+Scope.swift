//
//  IndicatorRuleDraft+Scope.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/10/26.
//

import Foundation


// MARK: - Scopes
public extension IndicatorRuleDraft {
    /// The named choices of a sequence's All steps in and a threshold's Count per: what the events share, as a list of
    /// key paths. A list reads as a named choice when it holds that choice's key paths in any order, repeats ignored,
    /// and as Custom otherwise. The draft's popup also reads a list as Custom once Custom is picked, or while it
    /// repeats a key path (``IndicatorRuleDraft/subscript(scope:)``).
    enum SameScope: CaseIterable, Hashable, Sendable {
        /// One process, by its audit token.
        case process
        /// One session, by the process's session ID.
        case session
        /// Nothing shared: any process, or the whole Mac.
        case any
        /// The key paths as typed.
        case custom

        /// The key path a session is compared by: the process's session ID, as Event Facts groups a session.
        public static let sessionKey = "process.session_id"

        /// The key paths a named choice writes, or `nil` for Custom.
        public var keys: [String]? {
            switch self {
            case .process: Seed.by
            case .session: [Self.sessionKey]
            case .any: []
            case .custom: nil
            }
        }

        /// - Parameter keys: A list's key paths.
        /// - Returns: The named choice that holds the same key paths, order and repeats ignored, else Custom.
        public init(_ keys: [String]) {
            let set = Set(keys)
            self = Self.allCases.first { $0.keys.map(Set.init) == set } ?? .custom
        }

        /// - Parameter list: The list it's picked for.
        /// - Returns: Its title in that list's popup.
        public func title(in list: KeyList) -> String {
            list == .sequence ? names.sequence : names.threshold
        }

        /// - Parameters:
        ///   - list: The list it's picked for.
        ///   - keys: The list's key paths, which Custom names.
        /// - Returns: How the rule's summary says it, such as "all in one process".
        func phrase(in list: KeyList, keys: [String]) -> String {
            let named = keys.filter { !$0.isEmpty }
            guard self != .custom || !named.isEmpty else { return Self.any.phrase(in: list, keys: []) }
            let phrase = list == .sequence ? names.sequencePhrase : names.thresholdPhrase
            return phrase.replacingOccurrences(of: "%keys", with: IndicatorRuleDraft.listed(named))
        }

        /// Its names, from the table.
        private var names: Names {
            Self.table[self] ?? Names(sequence: "", threshold: "", sequencePhrase: "", thresholdPhrase: "")
        }

        /// What the editor calls a choice: its title in each list's popup, and how the summary says it. `%keys` is
        /// Custom's key paths.
        private struct Names {
            let sequence, threshold, sequencePhrase, thresholdPhrase: String
        }

        /// Every name the editor gives a choice, in one place to rename them.
        private static let table: [SameScope: Names] = [
            .process: Names(sequence: "One process", threshold: "Process",
                            sequencePhrase: "all in one process", thresholdPhrase: "from one process"),
            .session: Names(sequence: "One session", threshold: "Session",
                            sequencePhrase: "all in one session", thresholdPhrase: "from one session"),
            .any: Names(sequence: "Any process", threshold: "Whole Mac",
                        sequencePhrase: "each step linked to an earlier one", thresholdPhrase: "on this Mac"),
            .custom: Names(sequence: "Custom…", threshold: "Custom…",
                           sequencePhrase: "all with the same %keys", thresholdPhrase: "with the same %keys"),
        ]
    }

    /// The scope a list's popup shows, which picking a named choice writes. Custom keeps the key paths as they are,
    /// and stays picked until a named choice is, so its rows show even while they hold a named choice's key paths.
    /// A list that repeats a key path reads as Custom too, so its rows show the repeat to remove. A named choice
    /// already held without repeats isn't written again, so the rule stays byte for byte as it opened.
    ///
    /// - Parameter list: The list.
    subscript(scope list: KeyList) -> SameScope {
        get {
            let keys = self[keys: list]
            return customScopes.contains(list) || Set(keys).count != keys.count ? .custom : SameScope(keys)
        }
        set {
            guard let keys = newValue.keys else {
                customScopes.insert(list)
                return
            }
            customScopes.remove(list)
            let current = self[keys: list]
            if SameScope(current) != newValue || Set(current).count != current.count { self[keys: list] = keys }
        }
    }

    /// Can a list's popup pick a choice? A sequence in any order needs what its steps share, so it can't have
    /// Any process.
    ///
    /// - Parameters:
    ///   - scope: The choice.
    ///   - list: The list.
    /// - Returns: Whether it's offered.
    func allows(_ scope: SameScope, in list: KeyList) -> Bool {
        !(list == .sequence && scope == .any && sequence.order == .unordered)
    }

    /// - Parameter names: Names or key paths.
    /// - Returns: Them in words: "a", "a and b", or "a, b and c".
    internal static func listed(_ names: [String]) -> String {
        guard names.count > 2 else { return names.joined(separator: " and ") }
        return names.dropLast().joined(separator: ", ") + " and " + (names.last ?? "")
    }
}


// MARK: - Key lists
public extension IndicatorRuleDraft.KeyList {
    /// What its popup's row is called.
    var title: String {
        switch self {
        case .sequence: "All steps in"
        case .threshold: "Count per"
        }
    }
}
