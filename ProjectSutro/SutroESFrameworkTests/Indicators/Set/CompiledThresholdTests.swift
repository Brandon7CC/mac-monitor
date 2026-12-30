//
//  CompiledThresholdTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Thresholds a set runs
/// Pins how a set compiles a threshold: as a one-step sequence whose step is its predicate's rule and whose table
/// carries its count, window and keys, kept across a set made from the same threshold, and refused, with why, when
/// the Security Extension can't run it. Counting itself is pinned with the engine.
final class CompiledThresholdTests: XCTestCase {
    /// Ten opens by one process within a minute, then quiet for 5 minutes.
    private let threshold = IndicatorThreshold(predicate: "event.open != nil", matches: 10, within: 60,
                                               by: ["process.audit_token.pid", "process.audit_token.pidversion"],
                                               suppress: 300)

    /// - Parameters:
    ///   - threshold: The threshold.
    ///   - id: Its indicator's identity.
    ///   - isEnabled: Is it on?
    /// - Returns: An indicator whose rule is the threshold.
    private func indicator(_ threshold: IndicatorThreshold, id: UUID = UUID(), isEnabled: Bool = true) -> Indicator {
        Indicator(id: id, name: "Opens", description: "", symbol: "star", color: .blue, rule: .threshold(threshold),
                  isEnabled: isEnabled)
    }

    /// A threshold compiles with no problem as one step, its predicate's rule, and a table whose program is keyed by
    /// its `by` values alone, never joins or comes early, and carries its count and what follows. A sequence's
    /// program carries none.
    func testAThresholdCompilesAsOneStep() throws {
        let counted = indicator(threshold)
        let compiled = CompiledIndicators([counted])
        XCTAssertEqual(compiled.problems, [])
        XCTAssertEqual(compiled.count, 1)
        XCTAssertEqual(compiled.sequences.count, 1)
        XCTAssertEqual(compiled.sequences[0].rule, counted.rule)
        let program = compiled.sequences[0].table.program
        XCTAssertEqual(program.threshold?.matches, 10)
        XCTAssertEqual(program.threshold?.suppress, 300)
        XCTAssertEqual(program.order, .unordered)
        XCTAssertEqual(program.stepCount, 1)
        XCTAssertEqual(program.atLeast, 1)
        XCTAssertEqual(program.within, 60)
        XCTAssertEqual(program.by, try threshold.by.map { try IndicatorField.record($0) })
        XCTAssertEqual(program.joins.map(\.count), [0])
        XCTAssertEqual(program.slotCount, 0)
        XCTAssertEqual(program.arrivesEarly, [false])
        let sequence = CompiledIndicators([sequenceIndicator(SequenceEngineTests.ordered())])
        XCTAssertNil(sequence.sequences[0].table.program.threshold)
    }

    /// A set made from the same threshold keeps its table, and a session its own, so its counts carry over. A
    /// changed threshold, or the same identity as a sequence, starts afresh.
    func testTheSameThresholdKeepsItsTable() {
        let id = UUID()
        let old = CompiledIndicators([indicator(threshold, id: id)])
        var other = threshold
        other.matches = 11
        let same = CompiledIndicators([indicator(threshold, id: id)], reusing: old)
        let changed = CompiledIndicators([indicator(other, id: id)], reusing: old)
        let sequence = CompiledIndicators([sequenceIndicator(SequenceEngineTests.ordered(), id: id)], reusing: old)
        XCTAssertTrue(same.sequences[0].table === old.sequences[0].table)
        XCTAssertFalse(changed.sequences[0].table === old.sequences[0].table)
        XCTAssertFalse(sequence.sequences[0].table === old.sequences[0].table)
        let chains = SessionChains(for: old)
        XCTAssertTrue(SessionChains(for: same, reusing: chains).tables[0] === chains.tables[0])
        XCTAssertFalse(SessionChains(for: changed, reusing: chains).tables[0] === chains.tables[0])
    }

    /// A threshold the Security Extension can't run is a problem, its shape before its predicate, and isn't run. One
    /// that's off compiles but isn't run either.
    func testProblemsAndOff() {
        var shape = threshold
        shape.matches = 1
        var predicate = threshold
        predicate.predicate = "event.open != nil AND"
        for broken in [shape, predicate] {
            let counted = indicator(broken)
            let compiled = CompiledIndicators([counted])
            XCTAssertEqual(compiled.problems.map(\.id), [counted.id])
            XCTAssertEqual(compiled.problems.first?.reason, broken.sensorProblem)
            XCTAssertEqual(compiled.sequences.count, 0)
        }
        let off = CompiledIndicators([indicator(threshold, isEnabled: false)])
        XCTAssertEqual(off.problems, [])
        XCTAssertEqual(off.sequences.count, 0)
    }
}
