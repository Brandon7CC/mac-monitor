//
//  IndicatorRuleDraftScopeTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/10/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Scopes
/// Pins the named choices of All steps in and Count per: a list reads as a named choice by its key paths as a set,
/// Custom stays picked once picked, a named choice writes its key paths only when they differ or repeat, the session's
/// key path is one the Security Extension compares, and a sequence in any order can't pick Any process.
final class IndicatorRuleDraftScopeTests: XCTestCase {
    typealias Scope = IndicatorRuleDraft.SameScope

    /// A list reads as a named choice whatever the order of its key paths and their repeats, else as Custom.
    func testAListReadsAsANamedChoiceAsASet() {
        let process = IndicatorRuleDraftTests.process
        XCTAssertEqual(Scope(process), .process)
        XCTAssertEqual(Scope(process.reversed()), .process)
        XCTAssertEqual(Scope(process + [process[0]]), .process)
        XCTAssertEqual(Scope([Scope.sessionKey]), .session)
        XCTAssertEqual(Scope([]), .any)
        XCTAssertEqual(Scope([""]), .custom)
        XCTAssertEqual(Scope([process[0]]), .custom)
        XCTAssertEqual(Scope(process + ["process.ppid"]), .custom)
        XCTAssertEqual(Scope.process.keys, IndicatorRuleDraft.Seed.by)
        XCTAssertEqual(Scope.any.keys, [])
        XCTAssertNil(Scope.custom.keys)
    }

    /// The session's key path is a record key path the Security Extension can compare.
    func testTheSessionKeyPathIsComparable() {
        XCTAssertNotNil(RecordKeyPaths.shared.nodes[Scope.sessionKey])
        XCTAssertNil(Indicator.keyPathProblem(Scope.sessionKey))
        let sequence = IndicatorSequence(order: .unordered, within: 5, by: [Scope.sessionKey], atLeast: 2, steps: [
            .init(name: "a", predicate: IndicatorRuleDraftTests.exec, join: []),
            .init(name: "b", predicate: IndicatorRuleDraftTests.open, join: []),
        ])
        XCTAssertNil(sequence.problem)
        XCTAssertNil(sequence.sensorProblem)
    }

    /// Picking a named choice writes its key paths, unless the list holds them already, so a rule opened with them in
    /// another order stays byte for byte. Custom keeps the key paths and stays picked until a named choice is.
    func testPickingAChoice() throws {
        let reversed = Array(IndicatorRuleDraftTests.process.reversed())
        let opened = Indicator.Rule.threshold(IndicatorThreshold(predicate: IndicatorRuleDraftTests.open, matches: 5,
                                                                 within: 60, by: reversed))
        var draft = IndicatorRuleDraft(opened)
        XCTAssertEqual(draft[scope: .threshold], .process)
        draft[scope: .threshold] = .process
        XCTAssertEqual(draft.rule, opened)

        draft[scope: .threshold] = .custom
        XCTAssertEqual(draft[scope: .threshold], .custom)
        XCTAssertEqual(draft.threshold.by, reversed)
        XCTAssertEqual(draft.keyIDs(in: .threshold).count, 2)

        draft[scope: .threshold] = .session
        XCTAssertEqual(draft.threshold.by, [Scope.sessionKey])
        XCTAssertEqual(draft.keyIDs(in: .threshold).count, 1)
        draft[scope: .threshold] = .any
        XCTAssertEqual(draft.threshold.by, [])
        XCTAssertEqual(draft[scope: .threshold], .any)
        draft[scope: .threshold] = .process
        XCTAssertEqual(draft.threshold.by, IndicatorRuleDraftTests.process)

        /// Each list keeps its own choice.
        XCTAssertEqual(draft[scope: .sequence], .process)
        draft[scope: .sequence] = .custom
        XCTAssertEqual(draft[scope: .threshold], .process)
    }

    /// A list that repeats a key path reads as Custom, so its rows show the repeat, and picking a named choice then
    /// writes that choice's key paths, which fixes it.
    func testPickingAChoiceFixesARepeat() {
        let process = IndicatorRuleDraftTests.process
        var draft = IndicatorRuleDraft(.event(IndicatorRuleDraftTests.exec))
        draft[scope: .threshold] = .custom
        draft.threshold.by = process + [process[0]]
        draft[scope: .threshold] = .process
        XCTAssertEqual(draft.threshold.by, IndicatorRuleDraft.Seed.by)
        XCTAssertEqual(draft[scope: .threshold], .process)

        draft.sequence.by = process + [process[0]]
        XCTAssertEqual(draft[scope: .sequence], .custom)
        draft[scope: .sequence] = .process
        XCTAssertEqual(draft.sequence.by, IndicatorRuleDraft.Seed.by)
        XCTAssertEqual(draft[scope: .sequence], .process)
    }

    /// A sequence in any order needs what its steps share, so it can't pick Any process. A threshold can.
    func testAnUnorderedSequenceCantPickAnyProcess() {
        var draft = IndicatorRuleDraft(.event(IndicatorRuleDraftTests.exec))
        XCTAssertTrue(draft.allows(.any, in: .sequence))
        draft.sequence.order = .unordered
        XCTAssertFalse(draft.allows(.any, in: .sequence))
        XCTAssertTrue(draft.allows(.session, in: .sequence))
        XCTAssertTrue(draft.allows(.any, in: .threshold))
    }

    /// Each list's row and choices have the editor's names.
    func testTheNames() {
        XCTAssertEqual(IndicatorRuleDraft.KeyList.sequence.title, "All steps in")
        XCTAssertEqual(IndicatorRuleDraft.KeyList.threshold.title, "Count per")
        XCTAssertEqual(Scope.allCases.map { $0.title(in: .sequence) },
                       ["One process", "One session", "Any process", "Custom…"])
        XCTAssertEqual(Scope.allCases.map { $0.title(in: .threshold) }, ["Process", "Session", "Whole Mac", "Custom…"])
    }
}
