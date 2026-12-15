//
//  SavedIndicatorSetLimitTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - A saved set past a limit
/// Pins what happens to a saved set that compiles past a set-wide limit, as one saved by a build that counted fewer
/// rules can: it's kept, and the indicators past the limit, the latest in the set's order first, are withheld and
/// listed as problems, with a notice. A change that withholds no new indicator is taken, so the set can be brought
/// back under the limit. One that would withhold another is refused, as before.
final class SavedIndicatorSetLimitTests: XCTestCase {
    /// An exec rule of its own for each number.
    ///
    /// - Parameter count: How many.
    /// - Returns: The indicators, in order.
    private func execRules(_ count: Int) -> [Indicator] {
        (0..<count).map { ownIndicator("\($0)", Self.execCheck + #" AND process.executable.name == "\#($0)""#) }
    }

    /// The shipped indicators and enough exec rules to put two past the per-type limit load as saved: the last two
    /// are withheld, the file isn't moved aside, and the notice says why. Removing one takes it, and removing the
    /// other brings every indicator back. Adding one past the limit is refused.
    func testASetPastTheRulesOnOneTypeIsKept() throws {
        let shippedOnExec = CompiledIndicators(Indicator.defaults).candidates(forType: Self.execTypeNumber)
        let own = execRules(IndicatorLimits.maxRulesPerType - shippedOnExec + 2)
        let saved = SavedIndicators(Indicator.defaults + own)
        let directory = try makeIndicatorDirectory()
        try writeIndicatorFile(XCTUnwrap(IndicatorFile(saved).encoded()), in: directory)
        let set = try makeSavedIndicatorSet(in: directory)
        set.load()

        let listed = set.send(IndicatorRequest(.list))
        XCTAssertEqual(listed.indicators, saved.indicators)
        XCTAssertEqual(listed.problems.map(\.id), own.suffix(2).map(\.id))
        XCTAssertEqual(listed.problems.first?.reason, """
            The Security Extension runs \(IndicatorLimits.maxRulesPerType) indicators on one event type at most, and \
            this one is past them on ES_EVENT_TYPE_NOTIFY_EXEC. Remove another to run it.
            """)
        let notice = try XCTUnwrap(listed.notice)
        XCTAssertTrue(notice.contains("2 indicators are past what the Security Extension runs"), notice)
        XCTAssertEqual(names(in: directory), [IndicatorFile.layout.fileName])
        XCTAssertEqual(set.current.candidates(forType: Self.execTypeNumber), IndicatorLimits.maxRulesPerType)

        let more = ownIndicator("More", Self.execCheck + " AND 1 == 1")
        let added = set.send(IndicatorRequest(.add, indicators: [more]))
        XCTAssertEqual(added.status, .invalid)
        XCTAssertFalse(added.changed)

        let one = set.send(IndicatorRequest(.remove, ids: [own[0].id]))
        XCTAssertEqual(one.status, .ok, one.failure ?? "")
        XCTAssertEqual(one.problems.map(\.id), [own.last?.id])
        let two = set.send(IndicatorRequest(.remove, ids: [own[1].id]))
        XCTAssertEqual(two.status, .ok, two.failure ?? "")
        XCTAssertEqual(two.problems, [])
    }

    /// A predicate within 4,096 characters but past 4,096 UTF-16 units, as CRLF line breaks make one, was taken by
    /// Mac Monitor 3.3, which counted characters. It doesn't set the saved file aside: the indicator is kept and
    /// listed as one that can't run, and a change to another indicator is still taken.
    func testAPredicateLongerInUnitsThanAnEarlierBuildCountedIsKept() throws {
        let lines = (0..<166).map { "process.pid == \(10_000 + $0) OR\r\n" }.joined()
        let legacy = ownIndicator("Legacy", Self.execCheck + " AND (\r\n" + lines + "process.pid == 1)")
        let predicate = try XCTUnwrap(legacy.predicate)
        XCTAssertLessThanOrEqual(predicate.count, StreamFilter.Predicate.maxLength)
        XCTAssertGreaterThan(predicate.utf16.count, StreamFilter.Predicate.maxLength)
        let saved = SavedIndicators(Indicator.defaults + [legacy])
        let directory = try makeIndicatorDirectory()
        try writeIndicatorFile(XCTUnwrap(IndicatorFile(saved).encoded()), in: directory)
        let set = try makeSavedIndicatorSet(in: directory)
        set.load()

        let listed = set.send(IndicatorRequest(.list))
        XCTAssertEqual(listed.indicators, saved.indicators)
        XCTAssertEqual(listed.problems.map(\.id), [legacy.id])
        XCTAssertEqual(names(in: directory), [IndicatorFile.layout.fileName])
        let other = ownIndicator("Other", Self.execCheck + #" AND process.executable.name == "other""#)
        let added = set.send(IndicatorRequest(.add, indicators: [other]))
        XCTAssertEqual(added.status, .ok, added.failure ?? "")
        let longer = ownIndicator("Longer", predicate)
        let refused = set.send(IndicatorRequest(.add, indicators: [longer]))
        XCTAssertEqual(refused.status, .invalid)
        XCTAssertEqual(refused.failure, IndicatorFileError.predicateTooLong("Longer").description)
    }

    /// Past the nodes in all, the latest indicators are withheld until the rest fit, each listed with the reason.
    func testASetPastTheNodesInAllWithholdsTheLatest() throws {
        let rules = (0..<330).map { index -> Indicator in
            let type = index.isMultiple(of: 2) ? "ES_EVENT_TYPE_NOTIFY_EXEC" : "ES_EVENT_TYPE_NOTIFY_OPEN"
            let terms = (0..<200).map { #"context == "\#($0)""# }.joined(separator: " OR ")
            return ownIndicator("\(index)", #"es_event_type == "\#(type)" AND target_path == "\#(index)" AND ("#
                                + terms + ")")
        }
        let (fitted, limit) = CompiledIndicators.withinLimits(rules, collections: IndicatorCollections())
        guard case .tooManyNodes? = limit else { return XCTFail("No limit: \(String(describing: limit))") }
        XCTAssertNoThrow(try IndicatorFile.validate(fitted))
        let withheld = fitted.problems.map(\.id)
        XCTAssertFalse(withheld.isEmpty)
        XCTAssertEqual(withheld, rules.suffix(withheld.count).map(\.id))
        XCTAssertTrue(fitted.problems.allSatisfy { $0.reason.contains("parts in all at most") },
                      fitted.problems.first?.reason ?? "")
        let one = CompiledIndicators(Array(rules.dropLast(withheld.count - 1)), collections: IndicatorCollections())
        XCTAssertGreaterThan(one.nodeCount, IndicatorLimits.maxNodes, "As few as fit are withheld")
    }
}
