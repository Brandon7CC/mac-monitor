//
//  IndicatorCollectionCheck.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - What's wrong with a collection as it's edited
/// What the collection sheet says about a collection as it's edited, worked out against the Mac's indicators and
/// collections: the problem under each field and each entry, the indicators that use it with the size each expands
/// to, why its name can't change and why it can't be deleted, and whether Save may keep it. The lines match what the
/// Security Extension refuses (``IndicatorCollection/problem``, a name another collection has, and an indicator the
/// change would stop running), so a change it would refuse isn't sent. Save also waits while the Mac's collection
/// isn't the one the sheet opened, so a change made meanwhile isn't overwritten.
public struct IndicatorCollectionCheck {
    /// An indicator that uses the collection.
    public struct User: Identifiable {
        /// The indicator.
        public let indicator: Indicator
        /// How long the longest of its predicates that use the collection expands to, in UTF-16 units as a
        /// predicate's parse counts them, or `nil` when one can't be expanded.
        public let length: Int?
        /// Why the Security Extension couldn't run it with the collection as it's edited, or `nil` when it could.
        public let problem: String?

        public var id: UUID { indicator.id }

        /// Its expanded size against a predicate's limit, such as "1,234 of 4,096 characters", or `nil` when it
        /// can't be expanded.
        public var size: String? {
            length.map { length in
                "\(IndicatorCollection.grouped(length)) of "
                    + "\(IndicatorCollection.grouped(StreamFilter.Predicate.maxLength)) characters"
            }
        }
    }

    /// The indicators that use it, in Settings' order.
    public let users: [User]
    /// Why its name can't be used, or `nil`. An empty name says nothing, as Save waits for one.
    public let nameProblem: String?
    /// Why its description can't be used, or `nil`.
    public let descriptionProblem: String?
    /// Why it has too few or too many entries, or `nil`.
    public let countProblem: String?
    /// Why each entry can't be used, by its row's id: its value, or its being listed above already. An empty value
    /// says nothing, as Save waits for one.
    public let entryProblems: [UUID: String]
    /// Why the Mac can't take another collection, or `nil`.
    public let setProblem: String?
    /// Why the collection the sheet opened can't be saved over: the Mac's changed or was removed since, or `nil`.
    public let staleProblem: String?
    /// Can't its name change, since indicators use it?
    public let isNameLocked: Bool
    /// Why its name can't change, or `nil` when it can.
    public let nameNote: String?
    /// Can it be deleted? One that's saved and that no indicator uses.
    public let canDelete: Bool
    /// Why it can't be deleted, naming the indicators that use it, or `nil`.
    public let deleteNote: String?
    /// May Save keep it? It changed, it has no problem, and every indicator that uses it still runs.
    public let canSave: Bool

    /// - Parameters:
    ///   - draft: The collection as it's edited.
    ///   - set: The Mac's indicators and collections.
    ///   - unreadable: The names of the saved collections the Security Extension can't read, which a new or renamed
    ///     collection can't take.
    public init(_ draft: IndicatorCollectionDraft, in set: IndicatorSet, unreadable: [String] = []) {
        let collection = draft.collection
        let saved = draft.original?.name
        let taken = Set(set.collections.names + unreadable).subtracting(saved.map { [$0] } ?? [])
        let takenProblem = taken.contains(collection.name)
            ? "This Mac already has a collection named $\(collection.name)." : nil
        nameProblem = collection.name.isEmpty ? nil : collection.nameProblem ?? takenProblem
        descriptionProblem = collection.descriptionProblem
        countProblem = collection.countProblem
        entryProblems = Self.entryProblems(of: draft.rows)
        setProblem = saved == nil && set.collections.count >= IndicatorCollections.maxCount
            ? IndicatorCollections.Problem.tooMany(set.collections.count + 1).description : nil
        staleProblem = Self.staleProblem(of: draft, in: set.collections)

        let used = saved ?? collection.name
        var expanding = set.collections
        if let saved, saved != collection.name { expanding.remove(named: saved) }
        try? expanding.set(collection)
        users = used.isEmpty ? [] : set.users(of: used).map { indicator in
            Self.user(indicator, of: used, with: expanding, checking: collection.problem == nil)
        }
        isNameLocked = saved != nil && !users.isEmpty
        canDelete = saved.flatMap { set.collections[$0] } != nil && users.isEmpty
        let names = users.map { "“\($0.indicator.name)”" }
        nameNote = isNameLocked
            ? "\(users.count == 1 ? "An indicator uses" : "\(users.count) indicators use") $\(used), so its name "
                + "can't change." : nil
        deleteNote = isNameLocked ? SavedIndicatorSet.usedProblem(names, use: used, change: "removed").description : nil
        canSave = draft.hasChanges && collection.problem == nil && takenProblem == nil && setProblem == nil
            && staleProblem == nil && users.allSatisfy { $0.problem == nil }
    }

    /// - Parameters:
    ///   - draft: The collection as it's edited.
    ///   - collections: The Mac's collections.
    /// - Returns: That the Mac's collection of the name the sheet opened changed or was removed since, or `nil` when
    ///   it's as the sheet opened it, the sheet added it, or it's the collection as edited, as it is once saved.
    private static func staleProblem(of draft: IndicatorCollectionDraft, in collections: IndicatorCollections)
        -> String? {
        guard let original = draft.original,
              collections[draft.name].map({ !$0.isIdentical(to: draft.collection) }) ?? true else { return nil }
        guard let current = collections[original.name] else {
            return "$\(original.name) was removed since you opened it."
        }
        return current.isIdentical(to: original) ? nil
            : "$\(original.name) changed since you opened it. Cancel and open it again to edit it as it is now."
    }

    /// - Parameter rows: The entries' rows.
    /// - Returns: Each entry's problem by its row's id: its value's (``IndicatorCollection/Entry/problem``), or, for
    ///   an entry listed again, its kind and its value's bytes the same, that it's listed twice. An empty value has
    ///   none.
    private static func entryProblems(of rows: [IndicatorCollectionDraft.Row]) -> [UUID: String] {
        var seen: Set<IndicatorCollection.Entry.Identity> = []
        var problems: [UUID: String] = [:]
        for row in rows where !row.entry.value.isEmpty {
            let twice = !seen.insert(row.entry.identity).inserted
            problems[row.id] = row.entry.problem ?? (twice ? IndicatorCollection.listedTwice(row.entry) : nil)
        }
        return problems
    }

    /// - Parameters:
    ///   - indicator: An indicator that uses the collection.
    ///   - name: The collection's name, without `$`.
    ///   - collections: The Mac's collections with the collection as it's edited.
    ///   - checking: Ask whether the Security Extension could run it? Not while the collection has a problem of its
    ///     own, which already keeps it from being saved.
    /// - Returns: Its longest expanded predicate that uses the collection, and why it couldn't run.
    private static func user(_ indicator: Indicator, of name: String, with collections: IndicatorCollections,
                             checking: Bool) -> User {
        let predicates = indicator.rule.predicates.map(\.predicate).filter {
            IndicatorCollections.names(in: $0).contains(name)
        }
        var length = 0
        for predicate in predicates {
            do throws(IndicatorCollections.UseProblem) {
                length = max(length, try (collections.expandedUses(in: predicate) ?? predicate).utf16.count)
            } catch {
                return User(indicator: indicator, length: nil, problem: error.description)
            }
        }
        return User(indicator: indicator, length: length,
                    problem: checking ? indicator.sensorProblem(with: collections) : nil)
    }
}
