//
//  IndicatorFactDescriptorTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/11/26.
//

import XCTest
import EndpointSecurity
@testable import SutroESFramework


// MARK: - An exec's standard descriptors
/// Pins the facts Start from an Event offers for an exec's standard input, output and error: one for each the exec
/// recorded as a pipe, a socket or a file, none for any other, the exact `SUBQUERY` each writes, and a rule written
/// from them that Text shows, Mac Monitor and the Security Extension both run, and that matches only its own shape.
final class IndicatorFactDescriptorTests: XCTestCase {
    /// The `SUBQUERY` a fact on standard input as a pipe writes.
    static let pipeOnInput = #"SUBQUERY(event.exec.fds, $fd, $fd.fd == 0 AND $fd.type == "PROX_FDTYPE_PIPE")"#
        + ".@count > 0"

    /// - Parameter fds: Its descriptors.
    /// - Returns: The corpus exec with them, and its record as the app reads it.
    /// - Throws: If it can't be made, stored or read.
    private func exec(_ fds: [FileDescriptor]) throws -> (message: Message, record: [String: Any]) {
        let message = try corpusExec { $0.fds = fds }
        let record = try XCTUnwrap(MessageValuesParityTests().records(of: [message]).first?.values as? [String: Any])
        return (message, record)
    }

    /// An exec with a pipe on 0, a socket on 1 and a file on 2, and a pipe on 3.
    ///
    /// - Returns: The exec, and its record as the app reads it.
    /// - Throws: If it can't be made, stored or read.
    private func piped() throws -> (message: Message, record: [String: Any]) {
        try exec([Self.descriptor(0, pipe: 7), Self.descriptor(1, PROX_FDTYPE_SOCKET),
                  Self.descriptor(2, PROX_FDTYPE_VNODE), Self.descriptor(3, pipe: 8)])
    }

    /// - Parameter record: An exec's record.
    /// - Returns: Its facts, with standard input as a pipe ticked.
    /// - Throws: If it has no such fact.
    private func pipedInput(_ record: [String: Any]) throws -> IndicatorFactSet {
        var set = try factSet(record)
        let input = try XCTUnwrap(set.facts.firstIndex { $0.label == "Standard input is a pipe" })
        set.facts[input].isTicked = true
        return set
    }

    /// - Parameter set: A fact set.
    /// - Returns: Its facts on the exec's descriptors.
    private func descriptorFacts(_ set: IndicatorFactSet) -> [IndicatorFact] {
        set.facts.filter { $0.keyPath == "event.exec.fds" }
    }

    /// An exec offers one fact for each of its standard descriptors that's a pipe, a socket or a file, in order,
    /// unticked, with its type and no comparison menu. A pipe on another descriptor offers none.
    func testAnExecsStandardDescriptorsAreOffered() throws {
        let set = try factSet(piped().record)
        let facts = descriptorFacts(set)
        XCTAssertEqual(facts.map(\.label), ["Standard input is a pipe", "Standard output is a socket",
                                            "Standard error is a file or terminal"])
        XCTAssertEqual(facts.map(\.text), ["PROX_FDTYPE_PIPE", "PROX_FDTYPE_SOCKET", "PROX_FDTYPE_VNODE"])
        XCTAssertTrue(facts.allSatisfy { !$0.isTicked && !$0.isMore && $0.comparisons.isEmpty })
        XCTAssertEqual(Set(set.facts.map(\.id)).count, set.facts.count, "Each fact is its own.")
        XCTAssertEqual(facts.first?.clause, nil, "Unticked")
    }

    /// An exec with no descriptors recorded offers none. Another offers its standard descriptors that are a pipe, a
    /// socket or a file, not a kqueue on 0 or a socket on 5. A close offers none.
    func testOnlyRecordedPipesSocketsAndFilesAreOffered() throws {
        XCTAssertEqual(descriptorFacts(try factSet(execFactRecord())), [])
        XCTAssertEqual(descriptorFacts(try factSet(exec([]).record)), [])
        let others = try factSet(exec([Self.descriptor(0, PROX_FDTYPE_KQUEUE), Self.descriptor(2, pipe: 4),
                                       Self.descriptor(5, PROX_FDTYPE_SOCKET)]).record)
        XCTAssertEqual(descriptorFacts(others).map(\.label), ["Standard error is a pipe"])
        XCTAssertEqual(descriptorFacts(try factSet(closeFactRecord())), [])
    }

    /// A ticked fact writes its `SUBQUERY`, and the rule joins each after the exec's own line.
    func testATickedDescriptorWritesItsSubquery() throws {
        var set = try factSet(piped().record)
        let input = try XCTUnwrap(set.facts.firstIndex { $0.label == "Standard input is a pipe" })
        let output = try XCTUnwrap(set.facts.firstIndex { $0.label == "Standard output is a socket" })
        set.facts[input].isTicked = true
        XCTAssertEqual(set.facts[input].clause, Self.pipeOnInput)
        XCTAssertNil(set.facts[input].valueProblem)
        set.facts[output].isTicked = true
        XCTAssertEqual(set.facts[output].clause, #"SUBQUERY(event.exec.fds, $fd, $fd.fd == 1 AND "#
                       + #"$fd.type == "PROX_FDTYPE_SOCKET").@count > 0"#)
        let lines = set.predicate.components(separatedBy: "\nAND ")
        XCTAssertEqual(lines.first, "event.exec != nil")
        XCTAssertEqual(lines.suffix(2), [Self.pipeOnInput, try XCTUnwrap(set.facts[output].clause)])
    }

    /// The rule opens in Text, as the builder can't show a `SUBQUERY`. Mac Monitor and the Security Extension both
    /// run it, and it matches the exec it came from and not one whose standard input is a file.
    func testARuleFromADescriptorRunsAndMatchesItsShape() throws {
        let (message, record) = try piped()
        let set = try pipedInput(record)
        let predicate = set.predicate
        XCTAssertNil(set.problem(with: try factCollections))
        var indicator = Indicator.new()
        indicator.rule = .event(predicate)
        XCTAssertNil(indicator.problem(with: try factCollections))
        XCTAssertNil(indicator.sensorProblem(with: try factCollections))
        XCTAssertEqual(PredicateEditorMode(text: predicate).mode, .text)
        let program = try IndicatorCompiler.compile(predicate).get().program
        let filed = try exec([Self.descriptor(0, PROX_FDTYPE_VNODE), Self.descriptor(1, pipe: 7)])
        let search = try StreamFilter.Predicate(predicate, for: .indicator)
        for (exec, matches) in [((message: message, record: record), true), (filed, false)] {
            XCTAssertEqual(verdict(program, on: exec.message).0, IndicatorVerdict(matches))
            XCTAssertEqual(try search.evaluate(on: exec.record as NSDictionary), matches)
        }
    }

    /// Each step of a sequence offers the same facts, and a sequence with one ticked runs.
    func testASequencesStepsOfferThemToo() throws {
        let (_, record) = try piped()
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        let made = try XCTUnwrap(IndicatorFactSequence(events: [
            (try pipedInput(record), record, start), (try pipedInput(record), record, start.addingTimeInterval(2)),
        ]))
        XCTAssertNil(made.problem(with: try factCollections))
        XCTAssertTrue(made.sequence.steps.allSatisfy { $0.predicate.hasSuffix(Self.pipeOnInput) })
        var indicator = Indicator.new()
        indicator.rule = .sequence(made.sequence)
        XCTAssertNil(indicator.sensorProblem(with: try factCollections))
    }
}
