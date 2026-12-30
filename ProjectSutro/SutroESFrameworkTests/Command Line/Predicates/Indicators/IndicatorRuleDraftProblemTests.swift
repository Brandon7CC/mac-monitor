//
//  IndicatorRuleDraftProblemTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/10/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Problems where they are
/// Pins each problem the editor shows in the place it's about: a step's name, predicate and links, each link's key
/// paths and step, and the sequence's shape in the editor's words. Also what deleting a step asks and takes with it.
final class IndicatorRuleDraftProblemTests: XCTestCase {
    private let exec = IndicatorRuleDraftTests.exec
    private let collections = IndicatorCollections()

    /// - Parameters:
    ///   - names: Each step's name.
    ///   - by: What every step's event shares.
    ///   - order: Whether the steps must match in their order.
    /// - Returns: A draft of that sequence, each step matching execs.
    private func draft(_ names: [String], by: [String] = IndicatorRuleDraftTests.process,
                       order: IndicatorSequence.Order = .ordered) -> IndicatorRuleDraft {
        let steps = names.map { IndicatorSequence.Step(name: $0, predicate: exec, join: []) }
        return IndicatorRuleDraft(.sequence(IndicatorSequence(order: order, within: 5, by: by, steps: steps)))
    }

    /// A step's name is checked where it is: empty, not a step's name, or an earlier step's.
    func testNameProblems() {
        var draft = draft(["a", "b", "a"])
        let ids = draft.steps.map(\.id)
        XCTAssertNil(draft.nameProblem(of: ids[0]))
        XCTAssertEqual(draft.nameProblem(of: ids[2]), "An earlier step has this name.")
        draft[step: ids[1]].name = "Bad Name"
        XCTAssertEqual(draft.nameProblem(of: ids[1]),
                       "Use a lowercase letter, then lowercase letters, digits and underscores.")
        draft[step: ids[1]].name = ""
        XCTAssertEqual(draft.nameProblem(of: ids[1]), "Give the step a name.")
        XCTAssertEqual(draft.problems(of: ids[1], collections: collections).name, "Give the step a name.")
    }

    /// A step's predicate is checked with its uses of collections expanded, and the Security Extension's problem
    /// shows only for a predicate that can be used.
    func testPredicateProblems() {
        var draft = draft(["a", "b"])
        let ids = draft.steps.map(\.id)
        XCTAssertEqual(draft.problems(of: ids[0], collections: collections), .init())
        XCTAssertTrue(draft.problems(of: ids[0], collections: collections).isEmpty)
        draft[step: ids[1]].predicate = "  "
        XCTAssertEqual(draft.problems(of: ids[1], collections: collections).predicate, "The predicate is empty.")
        draft[step: ids[1]].predicate = "process.ppid == $nowhere"
        XCTAssertNotNil(draft.problems(of: ids[1], collections: collections).predicate)
        draft[step: ids[1]].predicate = "process.ppid == 1"
        let problems = draft.problems(of: ids[1], collections: collections)
        XCTAssertNil(problems.predicate)
        XCTAssertNotNil(problems.sensor)
        XCTAssertTrue(problems.isEmpty)
    }

    /// A link's problem is its own: an empty key path, a step that isn't earlier, a key path that can't be compared,
    /// or the same link twice. Its step's problems hold the first, so its row is marked. A sequence in any order has
    /// no links, which its step says.
    func testLinkProblems() throws {
        var draft = draft(["a", "b", "c"], by: [])
        let ids = draft.steps.map(\.id)
        XCTAssertTrue(draft.addJoin(to: ids[1]))
        let join = try XCTUnwrap(draft[step: ids[1]].joins.first)
        XCTAssertEqual(draft.linkProblem(join.id, in: ids[1]), "Choose a key path.")
        XCTAssertEqual(draft.problems(of: ids[1], collections: collections).link, "Choose a key path.")
        XCTAssertFalse(draft.problems(of: ids[1], collections: collections).isEmpty)
        draft[step: ids[1]].joins[0].field = "target_path"
        draft[step: ids[1]].joins[0].stepField = "target_path"
        XCTAssertNil(draft.linkProblem(join.id, in: ids[1]))
        XCTAssertTrue(draft.problems(of: ids[1], collections: collections).isEmpty)
        draft[step: ids[1]].joins[0].step = ids[2]
        XCTAssertEqual(draft.linkProblem(join.id, in: ids[1]), "Choose a step before this one.")
        draft[step: ids[1]].joins[0].step = ids[0]
        draft[step: ids[1]].joins[0].field = "process.nothing_here"
        XCTAssertTrue(draft.linkProblem(join.id, in: ids[1])?.contains("process.nothing_here") == true)
        XCTAssertEqual(draft.problems(of: ids[1], collections: collections).link,
                       draft.linkProblem(join.id, in: ids[1]))
        draft[step: ids[1]].joins[0].field = "target_path"
        XCTAssertTrue(draft.addJoin(to: ids[1], field: "target_path"))
        let second = try XCTUnwrap(draft[step: ids[1]].joins.last)
        XCTAssertEqual(draft.linkProblem(second.id, in: ids[1]), "It's already linked.")
        XCTAssertNil(draft.linkProblem(UUID(), in: ids[1]))
        draft.sequence.order = .unordered
        XCTAssertEqual(draft.problems(of: ids[1], collections: collections).links,
                       "Steps in any order aren't linked. Remove these links.")
    }

    /// The sequence's shape is said in the editor's words, naming its controls, and its steps' problems aren't. A
    /// repeated key path is its Custom row's problem.
    func testShapeProblems() throws {
        var draft = draft(["a", "b"], by: [])
        XCTAssertEqual(draft.sequenceProblem, "Pick what all steps share, or link each step to an earlier one.")
        XCTAssertTrue(draft.addJoin(to: draft.steps[1].id, field: "target_path"))
        XCTAssertNil(draft.sequenceProblem)
        draft.sequence.order = .unordered
        XCTAssertEqual(draft.sequenceProblem,
                       "In any order, the steps need one process, one session or Custom key paths.")
        draft[scope: .sequence] = .session
        XCTAssertNil(draft.sequenceProblem)
        draft[step: draft.steps[0].id].predicate = ""
        XCTAssertNil(draft.sequenceProblem)
        draft.sequence.by = IndicatorRuleDraftTests.process + IndicatorRuleDraftTests.process
        XCTAssertEqual(draft[scope: .sequence], .custom)
        XCTAssertNil(draft.sequenceProblem)
        XCTAssertEqual(draft.keyProblem(of: draft.keyIDs(in: .sequence)[2], in: .sequence), "It's already listed.")
    }

    /// An empty Custom row says to choose a key path.
    func testAnEmptyKeyRow() throws {
        var draft = draft(["a", "b"])
        XCTAssertTrue(draft.addKey(to: .sequence))
        let id = try XCTUnwrap(draft.keyIDs(in: .sequence).last)
        XCTAssertEqual(draft.keyProblem(of: id, in: .sequence), "Choose a key path.")
    }

    /// Deleting asks first, unless the step has no predicate and no links and no step links to it, and says what goes
    /// with it. The step before the deleted one is in focus after, or the new first.
    func testDeletingAsksAndMovesTheFocus() throws {
        var draft = draft(["a", "b", "c"], by: [])
        let ids = draft.steps.map(\.id)
        XCTAssertTrue(draft.addJoin(to: ids[1], field: "target_path"))
        XCTAssertTrue(draft.addJoin(to: ids[2], field: "target_path", stepField: "path"))
        draft[step: ids[2]].joins[0].step = ids[0]
        XCTAssertTrue(draft.addJoin(to: ids[2], field: "process.ppid"))
        draft[step: ids[2]].joins[1].step = ids[0]
        XCTAssertEqual(draft.linkingSteps(to: ids[0]).map(\.id), [ids[1], ids[2]])
        XCTAssertEqual(draft.deletionNote(of: ids[0]),
                       "Its predicate goes with it, and the 3 links to it in b and c.")
        XCTAssertEqual(draft.deletionNote(of: ids[1]), "Its predicate and links go with it.")
        draft[step: ids[2]].joins[1].step = ids[1]
        XCTAssertEqual(draft.deletionNote(of: ids[1]), "Its predicate goes with it, and the link to it in c.")
        XCTAssertTrue(draft.asksBeforeDeleting(ids[0]))

        let added = try XCTUnwrap(draft.addStep())
        XCTAssertFalse(draft.asksBeforeDeleting(added))
        draft[step: added].predicate = exec
        XCTAssertTrue(draft.asksBeforeDeleting(added))
        draft[step: added].predicate = ""

        draft.focusedStepID = added
        XCTAssertNotNil(draft.deleteStep(added))
        XCTAssertEqual(draft.focusedStepID, ids[2])
        draft.focusedStepID = ids[0]
        XCTAssertNotNil(draft.deleteStep(ids[0]))
        XCTAssertEqual(draft.focusedStepID, ids[1])
    }
}
