//
//  IndicatorRuleDraftStepTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Steps
/// Pins how the editor's rule draft edits a sequence's steps: ids that last through every edit and move, joins that
/// follow the step they name through a rename, moves refused before a joined step, a delete that takes the joins naming
/// the step with it, unique names for added steps, `atLeast` kept within the steps, re-spelled steps kept byte for
/// byte, and key path rows with ids of their own.
final class IndicatorRuleDraftStepTests: XCTestCase {
    typealias Step = IndicatorSequence.Step
    typealias Join = IndicatorSequence.Join

    private let exec = IndicatorRuleDraftTests.exec

    /// - Parameters:
    ///   - names: Each step's name.
    ///   - joins: Each step's joins, by the name of the step each names.
    ///   - order: Whether the steps must match in their order.
    /// - Returns: A draft of a sequence of those steps, joined by `target_path`.
    private func draft(_ names: [String], joins: [String: [String]] = [:],
                       order: IndicatorSequence.Order = .ordered) -> IndicatorRuleDraft {
        let steps = names.map { name in
            Step(name: name, predicate: exec, join: (joins[name] ?? []).map {
                Join(field: "target_path", step: $0, stepField: "target_path")
            })
        }
        return IndicatorRuleDraft(.sequence(IndicatorSequence(order: order, within: 5,
                                                              by: IndicatorRuleDraftTests.process, steps: steps)))
    }

    /// - Parameter draft: A draft whose kind is a sequence.
    /// - Returns: Each step's name and the names its joins write.
    private func written(_ draft: IndicatorRuleDraft) throws -> [String: [String]] {
        let steps = try IndicatorRuleDraftTests.sequence(of: draft).steps
        return Dictionary(uniqueKeysWithValues: steps.map { ($0.name, $0.join.map(\.step)) })
    }

    /// A step keeps its id through renames, edits, moves, and other steps added and deleted, and no two share one.
    func testStepIDsLastThroughEditsAndMoves() throws {
        var draft = draft(["a", "b", "c"], joins: ["b": ["a"]])
        let ids = draft.steps.map(\.id)
        XCTAssertEqual(Set(ids).count, 3)
        draft[step: ids[2]].name = "renamed"
        draft[step: ids[2]].predicate = IndicatorRuleDraftTests.open
        XCTAssertTrue(draft.move(ids[2], .up))
        XCTAssertEqual(draft.steps.map(\.id), [ids[0], ids[2], ids[1]])
        XCTAssertEqual(draft.steps.map(\.name), ["a", "renamed", "b"])
        let added = try XCTUnwrap(draft.addStep())
        XCTAssertNotNil(draft.deleteStep(ids[0]))
        XCTAssertEqual(draft.steps.map(\.id), [ids[2], ids[1], added])
        XCTAssertEqual(draft[step: ids[2]].predicate, IndicatorRuleDraftTests.open)
    }

    /// Renaming a step renames every join that names it, even through a name another step has for a moment, and a
    /// join on the other step keeps naming that one.
    func testRenamingAStepRenamesTheJoinsThatNameIt() throws {
        var draft = IndicatorRuleDraft(try IndicatorRuleDraftTests.packSequence())
        let write = draft.steps[0].id
        for name in ["w", "", "executable", "written"] { draft[step: write].name = name }
        let sequence = try IndicatorRuleDraftTests.sequence(of: draft)
        XCTAssertEqual(sequence.steps[1].join, [Join(field: "target_path", step: "written", stepField: "target_path")])
        XCTAssertNil(sequence.problem)

        var colliding = self.draft(["a", "ab", "c", "d"], joins: ["c": ["a"], "d": ["ab"]])
        let ab = colliding.steps[1].id
        colliding[step: ab].name = "a"
        colliding[step: ab].name = "x"
        XCTAssertEqual(try written(colliding), ["a": [], "x": [], "c": ["a"], "d": ["x"]])
    }

    /// A step can't move above a step it joins, nor below a step that joins it, nor past either end. A refused move
    /// changes nothing.
    func testAStepCantMoveBeforeAStepItJoins() throws {
        let opened = try IndicatorRuleDraftTests.packSequence()
        var draft = IndicatorRuleDraft(opened)
        let (write, executable) = (draft.steps[0].id, draft.steps[1].id)
        for (id, direction) in [(write, IndicatorRuleDraft.Direction.up), (write, .down), (executable, .up),
                                (executable, .down)] {
            XCTAssertFalse(draft.canMove(id, direction))
            XCTAssertFalse(draft.move(id, direction))
        }
        XCTAssertEqual(draft.rule, opened)
        XCTAssertFalse(draft.canMove(UUID(), .up))

        let third = try XCTUnwrap(draft.addStep())
        XCTAssertTrue(draft.canMove(third, .up))
        XCTAssertTrue(draft.move(third, .up))
        XCTAssertEqual(draft.steps.map(\.id), [write, third, executable])
        XCTAssertTrue(draft.canMove(executable, .up))
        XCTAssertTrue(draft.canMove(write, .down))
        XCTAssertFalse(draft.canMove(write, .up))
        XCTAssertFalse(draft.canMove(executable, .down))
    }

    /// Deleting a step removes every join that names it, and says how many. A sequence keeps at least two steps.
    func testDeletingAStepRemovesTheJoinsThatNameIt() throws {
        var draft = draft(["a", "b", "c"], joins: ["b": ["a"], "c": ["a", "b"]])
        let (a, b) = (draft.steps[0].id, draft.steps[1].id)
        XCTAssertTrue(draft.canDeleteStep)
        XCTAssertEqual(draft.deleteStep(a), 2)
        XCTAssertEqual(try written(draft), ["b": [], "c": ["b"]])
        XCTAssertNil(try IndicatorRuleDraftTests.sequence(of: draft).problem)
        XCTAssertFalse(draft.canDeleteStep)
        XCTAssertNil(draft.deleteStep(b))
        XCTAssertNil(draft.deleteStep(UUID()))
        XCTAssertEqual(draft.steps.count, 2)
    }

    /// An added step comes last, with no predicate yet and a name no step has, up to eight steps.
    func testAddedStepsAreNamedUniquely() throws {
        var draft = IndicatorRuleDraft(.event(exec))
        draft.select(.sequence, runs: IndicatorRuleDraftTests.runsAll)
        let third = try XCTUnwrap(draft.addStep())
        XCTAssertEqual(draft[step: third].name, "step_3")
        XCTAssertEqual(draft[step: third].predicate, "")
        XCTAssertEqual(draft[step: third].joins, [])
        draft[step: third].name = "step_4"
        let fifth = try XCTUnwrap(draft.addStep())
        XCTAssertEqual(draft[step: fifth].name, "step_5")
        while draft.canAddStep { draft.addStep() }
        XCTAssertEqual(draft.steps.count, IndicatorSequence.Limits.steps.upperBound)
        XCTAssertNil(draft.addStep())
        XCTAssertEqual(Set(draft.steps.map(\.name)).count, draft.steps.count)
    }

    /// A step that's gone reads as an empty one and takes no edit, so a view that still holds its id can't crash or
    /// change another step.
    func testAStepThatsGoneTakesNoEdit() {
        var draft = draft(["a", "b"])
        let before = draft
        let gone = UUID()
        XCTAssertEqual(draft[step: gone].name, "")
        draft[step: gone].name = "z"
        draft[predicate: .step(gone)] = exec
        XCTAssertEqual(draft, before)
    }

    /// A step re-spelled, NFC to NFD, is an edit: its name and predicate keep the new bytes, the rule writes them, and
    /// the step is put in focus. `String`'s `==` takes the two spellings as one, where a predicate's compares bytes.
    func testARespelledStepIsKept() throws {
        let (composed, decomposed) = (IndicatorRuleDraftTests.composed, IndicatorRuleDraftTests.decomposed)
        var draft = IndicatorRuleDraft(.sequence(IndicatorSequence(order: .ordered, within: 5, steps: [
            Step(name: "caf\u{E9}", predicate: composed), Step(name: "b", predicate: composed),
        ])))
        let (first, second) = (draft.steps[0].id, draft.steps[1].id)
        draft.focusedStepID = first
        draft[predicate: .step(second)] = decomposed
        XCTAssertEqual(draft.focus, .step(second))
        draft[step: first].name = "cafe\u{301}"
        XCTAssertEqual(draft.focus, .step(first))
        let steps = try IndicatorRuleDraftTests.sequence(of: draft).steps
        XCTAssertTrue(steps[0].name.utf8.elementsEqual("cafe\u{301}".utf8))
        XCTAssertTrue(steps[1].predicate.utf8.elementsEqual(decomposed.utf8))
    }

    /// `atLeast` is every step for an ordered sequence, and follows the steps when it was every step. Picked lower,
    /// for an unordered sequence, it stays as steps come and never passes their count. The steps added have no
    /// predicate yet, so only the sequence's shape is checked.
    func testAtLeastStaysWithinTheSteps() throws {
        var draft = draft(["a", "b", "c"], order: .unordered)
        XCTAssertEqual(draft.atLeastRange, 2...3)
        let added = try XCTUnwrap(draft.addStep())
        XCTAssertEqual(draft.sequence.atLeast, 4)
        draft.sequence.atLeast = 2
        draft.addStep()
        XCTAssertEqual(draft.sequence.atLeast, 2)
        XCTAssertNil(try IndicatorRuleDraftTests.sequence(of: draft).shapeProblem)
        draft.sequence.atLeast = 5
        XCTAssertNotNil(draft.deleteStep(added))
        XCTAssertEqual(draft.sequence.atLeast, 4)

        draft.sequence.atLeast = 3
        draft.sequence.order = .ordered
        XCTAssertEqual(draft.sequence.atLeast, 4)
        XCTAssertNil(try IndicatorRuleDraftTests.sequence(of: draft).shapeProblem)
    }

    /// A join is added to a later step of an ordered sequence, naming the step just before it, and removed by its id.
    /// The first step, an unordered sequence's steps and a step with its most joins take none.
    func testJoinsAreAddedAndRemoved() throws {
        var draft = draft(["a", "b"])
        let (a, b) = (draft.steps[0].id, draft.steps[1].id)
        XCTAssertFalse(draft.canAddJoin(to: a))
        XCTAssertFalse(draft.addJoin(to: a, field: "target_path"))
        XCTAssertEqual(draft.earlierSteps(than: b).map(\.id), [a])
        XCTAssertTrue(draft.addJoin(to: b, field: "target_path"))
        XCTAssertTrue(draft.addJoin(to: b, field: "target_path", stepField: "file.path"))
        let joins = draft[step: b].joins
        XCTAssertEqual(joins.map(\.step), [a, a])
        XCTAssertEqual(try IndicatorRuleDraftTests.sequence(of: draft).steps[1].join, [
            Join(field: "target_path", step: "a", stepField: "target_path"),
            Join(field: "target_path", step: "a", stepField: "file.path"),
        ])
        draft.removeJoin(joins[0].id, from: b)
        XCTAssertEqual(draft[step: b].joins, [joins[1]])

        while draft.canAddJoin(to: b) { draft.addJoin(to: b) }
        XCTAssertEqual(draft[step: b].joins.count, IndicatorSequence.Limits.joins)
        XCTAssertNotNil(try IndicatorRuleDraftTests.sequence(of: draft).problem)

        var unordered = self.draft(["a", "b"], order: .unordered)
        XCTAssertFalse(unordered.addJoin(to: unordered.steps[1].id))
    }

    /// The key path lists, All steps in and Count per, keep every row as typed, an empty or repeated one
    /// included, and the validation says what's wrong with it, as each row's problem does. A list takes no more rows
    /// than its limit, and a row that's gone reads as empty and takes no change.
    func testKeyListsKeepEveryRow() throws {
        var draft = IndicatorRuleDraft(try IndicatorRuleDraftTests.packThreshold())
        XCTAssertEqual(draft[keys: .threshold], IndicatorRuleDraftTests.process)
        XCTAssertTrue(draft.addKey(to: .threshold))
        XCTAssertEqual(draft.threshold.by.count, 3)
        let ids = draft.keyIDs(in: .threshold)
        XCTAssertNotNil(draft.keyProblem(of: ids[2], in: .threshold))
        draft[key: ids[2], in: .threshold] = "process.audit_token.pid"
        XCTAssertEqual(draft.keyProblem(of: ids[2], in: .threshold), "It's already listed.")
        XCTAssertNil(draft.keyProblem(of: ids[0], in: .threshold))
        XCTAssertEqual(draft.threshold.problem, "by names a key path twice.")
        draft[key: ids[2], in: .threshold] = "process.nothing_here"
        XCTAssertTrue(draft.keyProblem(of: ids[2], in: .threshold)?.contains("process.nothing_here") == true)
        XCTAssertEqual(draft.keyProblem(of: ids[2], in: .threshold), draft.threshold.problem)
        draft.removeKey(ids[0], from: .threshold)
        XCTAssertEqual(draft.threshold.by, ["process.audit_token.pidversion", "process.nothing_here"])

        XCTAssertEqual(draft[key: ids[0], in: .threshold], "")
        draft[key: ids[0], in: .threshold] = "x"
        draft.removeKey(ids[0], from: .threshold)
        XCTAssertNil(draft.keyProblem(of: ids[0], in: .threshold))
        XCTAssertEqual(draft.threshold.by.count, 2)

        XCTAssertEqual(IndicatorRuleDraft.KeyList.sequence.limit, IndicatorSequence.Limits.byPaths)
        XCTAssertEqual(IndicatorRuleDraft.KeyList.threshold.limit, IndicatorThreshold.Limits.byPaths)
        while draft.canAddKey(to: .sequence) { draft.addKey("process.audit_token.pid", to: .sequence) }
        XCTAssertEqual(draft.sequence.by.count, IndicatorSequence.Limits.byPaths)
        XCTAssertFalse(draft.addKey(to: .sequence))
        XCTAssertEqual(draft.keyProblem(of: draft.keyIDs(in: .sequence)[7], in: .sequence), "It's already listed.")
    }

    /// A key path row keeps its id while it's listed, so the field being typed in keeps its key path when a row above
    /// it is removed. A removed row's id takes no write, each row added gets a new id, and a list written whole keeps
    /// one id for each row, the first ones as they were.
    func testKeyRowsKeepTheirIDs() throws {
        var draft = IndicatorRuleDraft(try IndicatorRuleDraftTests.packThreshold())
        draft.addKey("event.exec.cwd", to: .threshold)
        let ids = draft.keyIDs(in: .threshold)
        XCTAssertEqual(Set(ids).count, 3)
        XCTAssertEqual(draft.keyIDs(in: .sequence).count, draft.sequence.by.count)
        draft[key: ids[1], in: .threshold] += "_x"
        draft.removeKey(ids[0], from: .threshold)
        XCTAssertEqual(draft.keyIDs(in: .threshold), [ids[1], ids[2]])
        draft[key: ids[1], in: .threshold] += "y"
        draft[key: ids[0], in: .threshold] = "gone"
        XCTAssertEqual(draft.threshold.by, ["process.audit_token.pidversion_xy", "event.exec.cwd"])

        draft.threshold.by = ["a", "b", "c"]
        XCTAssertEqual(draft.keyIDs(in: .threshold).prefix(2), [ids[1], ids[2]])
        XCTAssertEqual(Set(draft.keyIDs(in: .threshold) + ids).count, 4)
        draft.threshold.by = []
        XCTAssertEqual(draft.keyIDs(in: .threshold), [])
    }
}


// MARK: - Taking a sequence
extension IndicatorRuleDraftStepTests {
    /// Start from an Event's sequence is taken whole: the kind picked, the rule the sequence, its joins on step ids,
    /// the last step in focus, and kept through switching kind and back.
    func testATakenSequenceIsTheRule() throws {
        let taken = IndicatorSequence(order: .ordered, within: 5, by: [], steps: [
            Step(name: "close", predicate: "event.close != nil"),
            Step(name: "exec", predicate: "event.exec != nil",
                 join: [Join(field: "event.exec.target.executable.path", step: "close", stepField: "target_path")])
        ])
        var draft = IndicatorRuleDraft(.event(""))
        draft.take(taken)
        XCTAssertEqual(draft.kind, .sequence)
        XCTAssertEqual(draft.rule, .sequence(taken))
        XCTAssertEqual(draft.steps[1].joins.first?.step, draft.steps[0].id)
        XCTAssertEqual(draft.focus, .step(draft.steps[1].id))
        XCTAssertTrue(draft.select(.event) { _ in true })
        XCTAssertEqual(draft.predicate, "event.exec != nil")
        XCTAssertTrue(draft.select(.sequence) { _ in true })
        XCTAssertEqual(draft.rule, .sequence(taken))
    }
}
