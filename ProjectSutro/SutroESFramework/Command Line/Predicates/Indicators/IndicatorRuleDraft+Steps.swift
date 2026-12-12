//
//  IndicatorRuleDraft+Steps.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - Steps
public extension IndicatorRuleDraft {
    /// A sequence's step as the editor holds it, with an id that lasts through every edit and move, for SwiftUI's
    /// `ForEach`. The ids are only the draft's. A rule names steps by name.
    struct Step: Identifiable, Hashable, Sendable {
        /// Its id, only in the draft.
        public let id: UUID
        /// What it's called, such as `download`.
        public var name: String
        /// The predicate its event matches.
        public var predicate: String
        /// The fields its event shares with earlier steps' events: Same as an earlier step.
        public var joins: [Join]
    }

    /// A join as the editor holds it: the step it names by that step's id, so a rename carries to it, even through a
    /// name another step has for a moment.
    struct Join: Identifiable, Hashable, Sendable {
        /// Its id, only in the draft, for SwiftUI's `ForEach`.
        public let id = UUID()
        /// The key path on its step's event.
        public var field: String
        /// The earlier step's id, or `nil` for a step the sequence doesn't have.
        public var step: UUID?
        /// The key path on the earlier step's event.
        public var stepField: String
        /// The step's name as the rule wrote it, which a join that names no step of the sequence keeps.
        var written: String
    }

    /// Which way a step moves.
    enum Direction: Int, Sendable {
        /// Toward the first step.
        case up = -1
        /// Toward the last step.
        case down = 1
    }

    /// A step by its id, as a binding edits it. Editing it, a re-spelling included (``identical(_:_:)``), puts it in
    /// focus. A step that's gone reads as an empty one and takes no edit, so a view that still holds its id changes
    /// nothing.
    ///
    /// - Parameter id: The step's id.
    subscript(step id: UUID) -> Step {
        get { steps.first { $0.id == id } ?? Step(id: id, name: "", predicate: "", joins: []) }
        set {
            guard newValue.id == id, let index = steps.firstIndex(where: { $0.id == id }),
                  !Self.identical(steps[index], newValue) else { return }
            steps[index] = newValue
            stepInFocus = id
        }
    }

    /// - Parameter id: A step's id.
    /// - Returns: The steps before it, which its joins can name.
    func earlierSteps(than id: UUID) -> [Step] {
        Array(steps.prefix { $0.id != id })
    }

    /// Can a step be added? A sequence has at most 8.
    var canAddStep: Bool {
        steps.count < IndicatorSequence.Limits.steps.upperBound
    }

    /// Can a step be deleted? A sequence keeps at least 2.
    var canDeleteStep: Bool {
        steps.count > IndicatorSequence.Limits.steps.lowerBound
    }

    /// The step counts At least may be, for its stepper: 2 to every step.
    var atLeastRange: ClosedRange<Int> {
        let fewest = IndicatorSequence.Limits.steps.lowerBound
        return fewest...max(fewest, steps.count)
    }

    /// Add a step last, with no predicate yet, named `step_` and the lowest number from its place up that no step
    /// has. It's put in focus. At Least that needed every step still does.
    ///
    /// - Returns: The new step's id, or `nil` when the sequence has its most steps.
    @discardableResult
    mutating func addStep() -> UUID? {
        guard canAddStep else { return nil }
        let names = Set(steps.map(\.name))
        let name = ((steps.count + 1)...).lazy.map { "step_\($0)" }.first { !names.contains($0) } ?? "step"
        let step = Step(id: UUID(), name: name, predicate: "", joins: [])
        keepingAtLeast { $0.append(step) }
        stepInFocus = step.id
        return step.id
    }

    /// - Parameter id: A step's id.
    /// - Returns: The other steps whose links name it, which deleting it removes, in order.
    func linkingSteps(to id: UUID) -> [Step] {
        steps.filter { $0.id != id && $0.joins.contains { $0.step == id } }
    }

    /// Does deleting a step ask first? Not for one with no predicate and no links that no other step links to, as a
    /// step just added is.
    ///
    /// - Parameter id: The step's id.
    /// - Returns: Whether it asks.
    func asksBeforeDeleting(_ id: UUID) -> Bool {
        let step = self[step: id]
        return step.predicate.contains { !$0.isWhitespace } || !step.joins.isEmpty || !linkingSteps(to: id).isEmpty
    }

    /// What deleting a step takes with it, as its confirmation says.
    ///
    /// - Parameter id: The step's id.
    /// - Returns: Its predicate and links, and the links in other steps that name it, by those steps' names.
    func deletionNote(of id: UUID) -> String {
        let linking = linkingSteps(to: id)
        guard !linking.isEmpty else { return "Its predicate and links go with it." }
        let links = linking.reduce(0) { count, step in count + step.joins.filter { $0.step == id }.count }
        let names = Self.listed(linking.map { title(of: $0.id) })
        return "Its predicate goes with it, and \(links == 1 ? "the link" : "the \(links) links") to it in \(names)."
    }

    /// Delete a step, and every join that names it. When it was in focus, the step before it is, or the new first.
    ///
    /// - Parameter id: The step's id.
    /// - Returns: How many joins were removed with it, or `nil` when the sequence has its fewest steps or no such step.
    @discardableResult
    mutating func deleteStep(_ id: UUID) -> Int? {
        guard canDeleteStep, let index = steps.firstIndex(where: { $0.id == id }) else { return nil }
        let (before, wasFocused) = (index > 0 ? steps[index - 1].id : nil, focusedStepID == id)
        var removed = 0
        keepingAtLeast { steps in
            steps.removeAll { $0.id == id }
            for index in steps.indices {
                let joins = steps[index].joins.count
                steps[index].joins.removeAll { $0.step == id }
                removed += joins - steps[index].joins.count
            }
        }
        if wasFocused { stepInFocus = before }
        return removed
    }

    /// Can a step move one place? Not past either end, and not so that a step comes before a step it joins.
    ///
    /// - Parameters:
    ///   - id: The step's id.
    ///   - direction: Which way.
    /// - Returns: Whether it can, for the step's up and down buttons.
    func canMove(_ id: UUID, _ direction: Direction) -> Bool {
        guard let index = steps.firstIndex(where: { $0.id == id }),
              steps.indices.contains(index + direction.rawValue) else { return false }
        let other = steps[index + direction.rawValue]
        let (first, second) = direction == .up ? (steps[index], other) : (other, steps[index])
        return !first.joins.contains { $0.step == second.id }
    }

    /// Move a step one place, when it can (``canMove(_:_:)``).
    ///
    /// - Parameters:
    ///   - id: The step's id.
    ///   - direction: Which way.
    /// - Returns: Whether it moved.
    @discardableResult
    mutating func move(_ id: UUID, _ direction: Direction) -> Bool {
        guard canMove(id, direction), let index = steps.firstIndex(where: { $0.id == id }) else { return false }
        steps.swapAt(index, index + direction.rawValue)
        return true
    }

    /// Can a step take another join? Only a later step of an ordered sequence, up to its most joins.
    ///
    /// - Parameter id: The step's id.
    /// - Returns: Whether it can.
    func canAddJoin(to id: UUID) -> Bool {
        guard sequence.order == .ordered, let index = steps.firstIndex(where: { $0.id == id }), index > 0 else {
            return false
        }
        return steps[index].joins.count < IndicatorSequence.Limits.joins
    }

    /// Add a join to a step, naming the step just before it, when it can take one (``canAddJoin(to:)``).
    ///
    /// - Parameters:
    ///   - id: The step's id.
    ///   - field: The key path on its event, or none yet.
    ///   - stepField: The key path on the earlier step's event, or `nil` for the same as `field`.
    /// - Returns: Whether it was added.
    @discardableResult
    mutating func addJoin(to id: UUID, field: String = "", stepField: String? = nil) -> Bool {
        guard canAddJoin(to: id), let earlier = earlierSteps(than: id).last else { return false }
        self[step: id].joins.append(Join(field: field, step: earlier.id, stepField: stepField ?? field,
                                         written: earlier.name))
        return true
    }

    /// Take a whole sequence, as Start from an Event writes one: its settings and steps, the last step in focus,
    /// and the sequence picked. It counts as an edit, not a seed, so switching kind and back keeps it. The caller
    /// checks the kind can be picked first (``canPick(_:runs:)``).
    ///
    /// - Parameter sequence: The sequence.
    mutating func take(_ sequence: IndicatorSequence) {
        let drafted = Self.draft(of: sequence)
        /// Steps first, so a sequence made ordered counts the new steps.
        steps = drafted.steps
        self.sequence = drafted.settings
        customScopes.remove(.sequence)
        Window.allCases.filter { $0.kind == .sequence }.forEach { windowUnits[$0] = nil }
        stepInFocus = steps.last?.id
        select(.sequence) { _ in true }
    }

    /// Remove a join from a step.
    ///
    /// - Parameters:
    ///   - joinID: The join's id.
    ///   - id: The step's id.
    mutating func removeJoin(_ joinID: UUID, from id: UUID) {
        self[step: id].joins.removeAll { $0.id == joinID }
    }
}


// MARK: - Reading and writing
extension IndicatorRuleDraft {
    /// - Parameter sequence: A sequence.
    /// - Returns: Its settings, and its steps with new ids, each join naming the nearest step before it of its name,
    ///   else the first step of that name anywhere, else none.
    static func draft(of sequence: IndicatorSequence) -> (settings: SequenceSettings, steps: [Step]) {
        let ids = sequence.steps.map { _ in UUID() }
        let steps = sequence.steps.enumerated().map { index, step in
            Step(id: ids[index], name: step.name, predicate: step.predicate, joins: step.join.map { join in
                let named = sequence.steps[..<index].lastIndex { $0.name == join.step }
                    ?? sequence.steps.firstIndex { $0.name == join.step }
                return Join(field: join.field, step: named.map { ids[$0] }, stepField: join.stepField,
                            written: join.step)
            })
        }
        return (SequenceSettings(order: sequence.order, within: sequence.within, by: sequence.by,
                                 atLeast: sequence.atLeast), steps)
    }

    /// The sequence as a rule writes it, each join naming its step's name now.
    var writtenSequence: IndicatorSequence {
        let names = Dictionary(steps.map { ($0.id, $0.name) }) { first, _ in first }
        return IndicatorSequence(order: sequence.order, within: sequence.within, by: sequence.by,
                                 atLeast: sequence.atLeast, steps: steps.map { step in
            IndicatorSequence.Step(name: step.name, predicate: step.predicate, join: step.joins.map { join in
                IndicatorSequence.Join(field: join.field, step: join.step.flatMap { names[$0] } ?? join.written,
                                       stepField: join.stepField)
            })
        })
    }

    /// Change the steps, and keep At least within them: every step when it was every step before, else no more than
    /// there are.
    ///
    /// - Parameter change: The change.
    private mutating func keepingAtLeast(_ change: (inout [Step]) -> Void) {
        let every = sequence.atLeast == steps.count
        var changed = steps
        change(&changed)
        steps = changed
        sequence.atLeast = every ? steps.count : min(sequence.atLeast, steps.count)
    }
}
