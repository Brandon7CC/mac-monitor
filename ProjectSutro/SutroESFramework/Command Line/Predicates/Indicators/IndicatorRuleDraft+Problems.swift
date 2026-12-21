//
//  IndicatorRuleDraft+Problems.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/10/26.
//

import Foundation


// MARK: - Problems where they are
/// What's wrong with a sequence, each problem for the place the editor shows it: a step's name, predicate and links in
/// that step, and the sequence's shape under its Rule card, in the editor's words. The validation
/// (``IndicatorSequence/problem``) still decides whether the rule can be saved, in the words `macmonitor` prints.
public extension IndicatorRuleDraft {
    /// What's wrong with one step, as its section shows it.
    struct StepProblems: Hashable, Sendable {
        /// Its name isn't one a step may have, or another step has it.
        public var name: String?
        /// Its predicate can't be used.
        public var predicate: String?
        /// The Security Extension can't run its predicate, when it can be used.
        public var sensor: String?
        /// Its links can't be, as a sequence in any order has none.
        public var links: String?
        /// The first of its links' own problems (``IndicatorRuleDraft/linkProblem(_:in:)``), which each link shows
        /// under it.
        public var link: String?

        /// Is anything wrong with it that keeps the rule from being used? The Security Extension's problem doesn't
        /// always.
        public var isEmpty: Bool {
            name == nil && predicate == nil && links == nil && link == nil
        }
    }

    /// - Parameters:
    ///   - id: A step's id.
    ///   - collections: The Mac's collections, which its predicate's uses are expanded with.
    /// - Returns: What's wrong with it, its links' first problem included (``linkProblem(_:in:)``).
    func problems(of id: UUID, collections: IndicatorCollections) -> StepProblems {
        let step = self[step: id]
        var problems = StepProblems(name: nameProblem(of: id))
        problems.link = step.joins.lazy.compactMap { linkProblem($0.id, in: id) }.first
        do throws(IndicatorCollections.UseProblem) {
            let expanded = try collections.expanded(step.predicate)
            problems.predicate = Indicator.problem(with: expanded)
            if problems.predicate == nil { problems.sensor = IndicatorCompiler.problem(with: expanded)?.description }
        } catch {
            problems.predicate = error.description
        }
        if sequence.order == .unordered, !step.joins.isEmpty {
            problems.links = "Steps in any order aren't linked. Remove these links."
        }
        return problems
    }

    /// - Parameter id: A step's id.
    /// - Returns: Why its name can't be used, or `nil` when it can: it's empty, isn't a lowercase letter then
    ///   lowercase letters, digits and underscores, or an earlier step has it.
    func nameProblem(of id: UUID) -> String? {
        let name = self[step: id].name
        guard !name.isEmpty else { return "Give the step a name." }
        guard name.range(of: IndicatorSequence.Limits.stepName, options: .regularExpression) != nil else {
            return "Use a lowercase letter, then lowercase letters, digits and underscores."
        }
        return earlierSteps(than: id).contains { $0.name == name } ? "An earlier step has this name." : nil
    }

    /// - Parameters:
    ///   - joinID: A link's id.
    ///   - id: Its step's id.
    /// - Returns: Why the link can't be used, or `nil` when it can or it's gone: a key path that's empty or can't be
    ///   compared, a step that isn't before its own, or the same link twice.
    func linkProblem(_ joinID: UUID, in id: UUID) -> String? {
        let joins = self[step: id].joins
        guard let index = joins.firstIndex(where: { $0.id == joinID }) else { return nil }
        let join = joins[index]
        guard !join.field.isEmpty, !join.stepField.isEmpty else { return "Choose a key path." }
        guard let step = join.step, earlierSteps(than: id).contains(where: { $0.id == step }) else {
            return "Choose a step before this one."
        }
        if let problem = Indicator.keyPathProblem(join.field) ?? Indicator.keyPathProblem(join.stepField) {
            return problem
        }
        let same = joins[..<index].contains {
            $0.field == join.field && $0.step == step && $0.stepField == join.stepField
        }
        return same ? "It's already linked." : nil
    }

    /// Why the sequence's shape can't be used, in the editor's words, or `nil` when it can. Its steps' own problems
    /// aren't here, nor a Custom row's (``keyProblem(of:in:)``).
    var sequenceProblem: String? {
        let by = sequence.by
        guard IndicatorSequence.Limits.steps.contains(steps.count) else {
            let limits = IndicatorSequence.Limits.steps
            return "A sequence has \(limits.lowerBound) to \(limits.upperBound) steps."
        }
        guard by.count <= IndicatorSequence.Limits.byPaths else {
            return "Pick at most \(IndicatorSequence.Limits.byPaths) key paths in \(KeyList.sequence.title)."
        }
        let linked = Set(steps.flatMap { $0.joins.map { "\(String(describing: $0.step)) \($0.stepField)" } })
        guard linked.count <= IndicatorSequence.Limits.joinedFields else {
            return "The links read at most \(IndicatorSequence.Limits.joinedFields) key paths of earlier steps."
        }
        if sequence.order == .unordered, by.isEmpty {
            return "In any order, the steps need one process, one session or Custom key paths."
        }
        if sequence.order == .ordered, by.isEmpty, steps.dropFirst().contains(where: { $0.joins.isEmpty }) {
            return "Pick what all steps share, or link each step to an earlier one."
        }
        return nil
    }
}
