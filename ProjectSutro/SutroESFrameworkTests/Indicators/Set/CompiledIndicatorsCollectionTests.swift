//
//  CompiledIndicatorsCollectionTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Collections a set compiles
/// Pins how a set compiles indicators that use collections: each rule runs expanded, its hit is made from the indicator
/// as written, one whose uses can't be expanded is a problem that's kept and never a throw, the predicates' cache
/// and a sequence's table compare the expanded rules, and a threshold's predicate is expanded too.
final class CompiledIndicatorsCollectionTests: XCTestCase {
    /// Every exec.
    private static let everyExec = CompiledIndicatorsTests.everyExec

    /// - Parameter entries: The collection's entries.
    /// - Returns: The Mac's collections: only one, named `paths`.
    /// - Throws: Never, for one collection.
    private func paths(_ entries: [IndicatorCollection.Entry]) throws -> IndicatorCollections {
        try IndicatorCollections([IndicatorCollection(name: "paths", holds: .paths, entries: entries)])
    }

    /// The Mac's collections when `paths` holds every absolute path.
    private var everyPath: IndicatorCollections {
        get throws { try paths([.init(.prefix, "/")]) }
    }

    /// - Parameters:
    ///   - predicate: A rule on one event.
    ///   - id: Its identity.
    /// - Returns: An indicator of someone's own with that rule.
    private func indicator(_ predicate: String, id: UUID = UUID()) -> Indicator {
        Indicator(id: id, name: "Uses paths", description: "", symbol: "star", color: .blue, predicate: predicate)
    }

    /// A rule that uses a collection runs as it expands: an exec matches when the collection holds its path, and
    /// not when it doesn't.
    func testARuleRunsExpanded() throws {
        let uses = indicator(Self.everyExec + " AND target_path IN $paths")
        let message = try exec()
        var values = MessageValueCache()
        let matching = CompiledIndicators([uses], collections: try everyPath)
        XCTAssertEqual(matching.problems, [])
        XCTAssertEqual(matching.hits(for: message, values: &values).map(\.id), [uses.id])
        let other = CompiledIndicators([uses], collections: try paths([.init(.literal, "/no/such/program")]))
        XCTAssertEqual(other.problems, [])
        XCTAssertEqual(other.hits(for: message, values: &values), [])
    }

    /// The hit is the indicator's as it was written: a shipped indicator that uses a collection, compiled as it
    /// ships, isn't edited, which it would be if the hit were made from its expanded rule.
    func testTheHitIsTheIndicatorsAsWritten() throws {
        let shipped = indicator(Self.everyExec + " AND target_path IN $paths")
        let compiled = CompiledIndicators([shipped], defaults: [shipped.id: shipped], collections: try everyPath)
        var values = MessageValueCache()
        let hit = try XCTUnwrap(compiled.hits(for: try exec(), values: &values).first)
        XCTAssertTrue(hit.isDefault)
        XCTAssertFalse(hit.edited)
        XCTAssertEqual(hit.name, shipped.name)
    }

    /// An indicator whose uses can't be expanded, such as one naming a collection the Mac doesn't have, is a problem
    /// that says why, kept and not run, as a rule that doesn't compile is. The rest of the set runs. One that's off
    /// lists its problem too.
    func testOneThatCantBeExpandedIsAProblem() throws {
        let missing = indicator(Self.everyExec + " AND target_path IN $missing")
        var off = indicator(Self.everyExec + " AND process.executable.path IN $paths")
        off.isEnabled = false
        let wrongField = indicator(Self.everyExec + " AND process.executable.name IN $paths")
        let fine = indicator(Self.everyExec)
        let compiled = CompiledIndicators([missing, wrongField, fine, off], collections: try everyPath)
        XCTAssertEqual(compiled.problems.map(\.id), [missing.id, wrongField.id])
        XCTAssertEqual(compiled.problems.first?.reason, "There's no collection named $missing.")
        XCTAssertEqual(compiled.problems.last?.reason,
                       "$paths has prefix entries, which match paths, but process.executable.name isn't a path.")
        XCTAssertEqual(compiled.count, 1)
        var values = MessageValueCache()
        XCTAssertEqual(compiled.hits(for: try exec(), values: &values).map(\.id), [fine.id])
        XCTAssertEqual(CompiledIndicators([missing], collections: IndicatorCollections()).problems.count, 1)
    }

    /// Programs are shared and reused by the expanded text: a rule written out shares its program with one that
    /// expands to it, a set made from another with the same collections compiles nothing, and one whose collection
    /// changed compiles the rule again.
    func testTheCacheComparesExpandedText() throws {
        let written = indicator(Self.everyExec + #" AND target_path BEGINSWITH "/""#)
        let uses = indicator(Self.everyExec + " AND target_path IN $paths")
        let first = CompiledIndicators([written, uses], collections: try everyPath)
        XCTAssertEqual(first.programCount, 1)
        XCTAssertEqual(first.compiledCount, 1)
        XCTAssertEqual(CompiledIndicators([uses], collections: try everyPath, reusing: first).compiledCount, 0)
        let changed = CompiledIndicators([uses], collections: try paths([.init(.prefix, "/usr/")]), reusing: first)
        XCTAssertEqual(changed.compiledCount, 1)
    }

    /// A sequence's step and a threshold's predicate are expanded. A set made from another keeps a sequence's open
    /// chains while its expanded rule is the same, the collections it doesn't use changing included, and starts it
    /// over once a collection it uses changes.
    func testASequenceKeepsItsChainsOnlyWhileItsCollectionsAreTheSame() throws {
        let id = UUID()
        var steps = SequenceEngineTests.ordered().steps
        steps[1].predicate += " AND target_path IN $paths"
        let sequence = sequenceIndicator(IndicatorSequence(order: .ordered, within: 5, steps: steps), id: id)
        let unused = IndicatorCollection(name: "unused", entries: [.init(.literal, "x")])
        let old = CompiledIndicators([sequence], collections: try everyPath)
        XCTAssertEqual(old.problems, [])
        let messages = try recordedEvents(SequenceEngineTests.download)
        var values = MessageValueCache()
        _ = old.hits(for: messages[0], values: &values)
        var more = try everyPath
        try more.set(unused)
        let same = CompiledIndicators([sequence], collections: more, reusing: old)
        XCTAssertTrue(same.sequences[0].table === old.sequences[0].table)
        XCTAssertEqual(matchingLines(same, [messages[1]], matching: id), [1])

        _ = old.hits(for: messages[0], values: &values)
        let wider = try paths([.init(.prefix, "/"), .init(.literal, "x")])
        let changed = CompiledIndicators([sequence], collections: wider, reusing: old)
        XCTAssertFalse(changed.sequences[0].table === old.sequences[0].table)
        XCTAssertEqual(matchingLines(changed, [messages[1]], matching: id), [])
        let missing = CompiledIndicators([sequence], collections: IndicatorCollections())
        XCTAssertEqual(missing.problems.first?.reason, "The step chmod: There's no collection named $paths.")

        let threshold = Indicator(name: "Opens", description: "", symbol: "star", color: .blue, rule: .threshold(
            IndicatorThreshold(predicate: "event.open != nil AND target_path IN $paths", matches: 2, within: 60)))
        XCTAssertEqual(CompiledIndicators([threshold], collections: try everyPath).problems, [])
        XCTAssertEqual(CompiledIndicators([threshold], collections: IndicatorCollections()).problems.map(\.reason),
                       ["There's no collection named $paths."])
    }

    /// - Returns: The synthetic corpus's first exec.
    /// - Throws: The error making the corpus, or a failure when it has no exec.
    private func exec() throws -> Message {
        try XCTUnwrap(SyntheticCorpus.records().map(\.message)
            .first { $0.es_event_type == "ES_EVENT_TYPE_NOTIFY_EXEC" })
    }
}
