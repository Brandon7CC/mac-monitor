//
//  IndicatorFactSequenceTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/11/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Events as a sequence
/// Pins what Start from an Event offers for several events: steps in time order named by their events, a window from
/// the ladder that holds the gap, what ties the steps (one process, one session or a link for every later step), the
/// exact links offered, never one for a target path the store wrote "Not supported" for or an exec's, and the sequence
/// it writes, which the editor takes whenever it can be chosen.
final class IndicatorFactSequenceTests: XCTestCase {
    private let start = Date(timeIntervalSince1970: 1_800_000_000)

    /// - Parameter events: Each event's record and seconds after the start.
    /// - Returns: The sequence, or `nil`.
    /// - Throws: If a record has no facts.
    private func sequence(_ events: [([String: Any], TimeInterval)]) throws -> IndicatorFactSequence? {
        try IndicatorFactSequence(events: events.map { record, offset in
            (try factSet(record), record, start.addingTimeInterval(offset))
        })
    }

    /// - Parameter made: A sequence.
    /// - Returns: Its links' labels, in order.
    private func labels(_ made: IndicatorFactSequence) -> [String] {
        made.links.map(\.label)
    }

    func testTheWindowHoldsTheGap() throws {
        let gaps: [(TimeInterval, Int)] = [(1.1, 5), (40, 60), (7_200, 7_200), (30 * 3_600, 86_400)]
        for (gap, within) in gaps {
            let made = try XCTUnwrap(sequence([(closeFactRecord(), 0), (execFactRecord("/private/tmp/update"), gap)]))
            XCTAssertEqual(made.within, within, "\(gap)")
            XCTAssertNil(made.sequence.problem, "\(gap)")
        }
        let close = try XCTUnwrap(sequence([(closeFactRecord(), 0), (execFactRecord(), 1.1)]))
        XCTAssertEqual(close.gapText, "They were 1.1 s apart.")
    }

    func testStepsAreInTimeOrderAndNamedByTheirEvents() throws {
        let made = try XCTUnwrap(sequence([(execFactRecord(), 3), (closeFactRecord(), 0), (execFactRecord(), 5)]))
        XCTAssertEqual(made.steps.map(\.name), ["close", "exec", "exec_2"])
        XCTAssertEqual(made.steps.map(\.event), [1, 0, 2])
        XCTAssertTrue(made.steps.allSatisfy { $0.name.range(of: IndicatorSequence.Limits.stepName,
                                                             options: .regularExpression) != nil })
    }

    func testWhatTiesTheSteps() throws {
        let process = try XCTUnwrap(sequence([(closeFactRecord(pid: 4120), 0), (execFactRecord(pid: 4120), 1)]))
        XCTAssertEqual(process.scope, .process)
        XCTAssertNil(process.processNote)
        let session = try XCTUnwrap(sequence([(closeFactRecord(pid: 4122), 0), (execFactRecord(pid: 4131), 1)]))
        XCTAssertEqual(session.scope, .session)
        XCTAssertEqual(session.processNote, "Not here: pid 4122 then 4131.")
        var neither = try XCTUnwrap(sequence([(closeFactRecord("/private/tmp/a", pid: 4122, session: 1), 0),
                                              (execFactRecord("/usr/bin/true", pid: 4131, session: 2), 1)]))
        XCTAssertEqual(neither.scope, .any)
        let collections = try factCollections
        XCTAssertEqual(neither.problem(with: collections),
                       "Tie the steps: tick a shared value, Same process or Same session.")
        XCTAssertEqual(neither.sessionNote, "Not here: session 1 then 2.")
        XCTAssertTrue(neither.links.isEmpty)
        neither.scope = .session
        XCTAssertNil(neither.problem(with: collections))
    }

    func testEveryLaterStepMustBeTied() throws {
        let collections = try factCollections
        let untied = try XCTUnwrap(sequence([(closeFactRecord(pid: 4122, session: 1), 0),
                                             (execFactRecord("/private/tmp/update", pid: 4131, session: 2), 1),
                                             (flowFactRecord(by: "/usr/bin/true", pid: 4140, session: 3), 2)]))
        XCTAssertEqual(untied.scope, .any)
        XCTAssertEqual(untied.links.map { [$0.step, $0.earlier] }, [[1, 0]])
        XCTAssertEqual(untied.problem(with: collections),
                       "Tie the steps: tick a shared value, Same process or Same session.")
        XCTAssertNotNil(untied.sequence.problem)
        let tied = try XCTUnwrap(sequence([(closeFactRecord(pid: 4122, session: 1), 0),
                                           (execFactRecord("/private/tmp/update", pid: 4131, session: 2), 1),
                                           (flowFactRecord(by: "/private/tmp/update", pid: 4131, session: 3), 2)]))
        XCTAssertEqual(labels(tied), ["Runs that file", "Run by that file", "Run by the program it ran"])
        XCTAssertNil(tied.problem(with: collections))
        XCTAssertNil(tied.sequence.problem)
    }

    func testAStepThatCantBeUsedIsAProblem() throws {
        var made = try XCTUnwrap(sequence([(closeFactRecord(pid: 4120), 0), (execFactRecord(pid: 4120), 1)]))
        let collections = try factCollections
        XCTAssertNil(made.problem(with: collections))
        let name = try XCTUnwrap(made.steps[1].facts.facts.firstIndex {
            $0.keyPath == "event.exec.target.executable.name"
        })
        made.steps[1].facts.facts[name].isTicked = true
        made.steps[1].facts.facts[name].choose(.inCollection(name: "missing_names", title: "Missing names"))
        XCTAssertNotNil(made.problem(with: collections))
    }

    func testAFileWrittenThenRunIsLinked() throws {
        let made = try XCTUnwrap(sequence([(closeFactRecord(pid: 4122, session: 1), 0),
                                           (execFactRecord("/private/tmp/update", pid: 4131, session: 2), 1.1)]))
        XCTAssertEqual(labels(made), ["Runs that file"])
        let link = try XCTUnwrap(made.links.first)
        XCTAssertTrue(link.isTicked)
        XCTAssertEqual(link.value, "/private/tmp/update")
        XCTAssertEqual([link.step, link.earlier], [1, 0])
        XCTAssertNil(made.problem(with: try factCollections))
        let written = made.sequence
        XCTAssertNil(written.problem)
        XCTAssertEqual(written.within, 5)
        XCTAssertEqual(written.by, [])
        let runs = IndicatorSequence.Join(field: "event.exec.target.executable.path", step: "close",
                                          stepField: "target_path")
        XCTAssertEqual(written.steps[1].join, [runs])
        XCTAssertEqual(written.steps[0].predicate,
                       "event.close != nil\nAND target_path == \"/private/tmp/update\"")
    }

    func testAnExecRunAgainIsTheSameProgram() throws {
        let made = try XCTUnwrap(sequence([(execFactRecord(pid: 4120, session: 1), 0),
                                           (execFactRecord(pid: 4131, session: 2), 1)]))
        XCTAssertEqual(labels(made), ["Runs the same program", "Same program"])
        XCTAssertEqual(made.links.first?.field, "event.exec.target.executable.path")
        XCTAssertEqual(made.links.first?.stepField, "event.exec.target.executable.path")
    }

    func testEventsWithNoTargetArentLinkedByIt() throws {
        let made = try XCTUnwrap(sequence([(forkFactRecord(pid: 4120, session: 1), 0),
                                           (flowFactRecord(pid: 4131, session: 2), 1)]))
        XCTAssertTrue(made.links.isEmpty)
        let forks = try XCTUnwrap(sequence([(forkFactRecord(pid: 4120, session: 1), 0),
                                            (forkFactRecord(pid: 4131, session: 2), 1)]))
        XCTAssertEqual(labels(forks), ["Same program"])
    }

    func testTwoToEightEvents() throws {
        XCTAssertNil(try sequence([(execFactRecord(), 0)]))
        let nine = try (0..<9).map { (try execFactRecord(), TimeInterval($0)) }
        XCTAssertNil(try sequence(nine))
        XCTAssertNotNil(try sequence(Array(nine.prefix(8))))
    }
}
