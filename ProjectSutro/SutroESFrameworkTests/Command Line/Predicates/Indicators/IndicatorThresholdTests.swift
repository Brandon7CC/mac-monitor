//
//  IndicatorThresholdTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Thresholds
/// Pins how a threshold indicator reads, writes and is checked: as the indicators repository's pack ships one, saved
/// in a set, and refused for each way its count, window and keys can't make a threshold.
final class IndicatorThresholdTests: XCTestCase {
    /// A threshold as a pack ships one: ten opens by one process within a minute.
    static let packEntry = #"""
    {"color": "orange", "description": "One process opened many files in a minute.",
     "id": "5D0A8C1E-3B7F-4E2A-9C61-0F4B2D8E7A13", "isEnabled": true, "kind": "threshold", "minEngine": "3.4.0",
     "name": "Many opens", "revision": 1,
     "threshold": {"predicate": "event.open != nil", "matches": 10, "within": 60,
                   "by": ["process.audit_token.pid", "process.audit_token.pidversion"], "suppress": 3600},
     "severity": "low", "symbol": "doc.fill", "tableMarks": ["dot"], "tactic": "collection"}
    """#

    /// A process's audit token, which `by` names to count each process apart.
    private static let process = ["process.audit_token.pid", "process.audit_token.pidversion"]

    /// A pack's threshold entry reads as a threshold with its count, window, keys and suppression, has no predicate on
    /// one event, so a single match is never tagged as it's exported, and can be used by this build.
    func testPackEntryReads() throws {
        let indicator = try JSONDecoder().decode(Indicator.self, from: Data(Self.packEntry.utf8))
        let threshold = try XCTUnwrap(indicator.threshold)
        XCTAssertEqual(threshold, IndicatorThreshold(predicate: "event.open != nil", matches: 10, within: 60,
                                                     by: Self.process, suppress: 3_600))
        XCTAssertEqual(indicator.rule.kind, .threshold)
        XCTAssertNil(indicator.predicate)
        XCTAssertNil(indicator.eventPredicate)
        XCTAssertNil(indicator.sequence)
        XCTAssertEqual(indicator.minEngine, ReleaseVersion(3, 4, 0))
        XCTAssertTrue(indicator.isSupported)
        XCTAssertNil(indicator.problem)
        XCTAssertNil(indicator.sensorProblem)
        XCTAssertEqual(indicator.rule.predicates.map(\.step), [nil])
        XCTAssertEqual(indicator.rule.predicates.map(\.predicate), ["event.open != nil"])
    }

    /// A threshold writes its kind and its threshold, every key of it, `by` included and `suppress` when it's set, and
    /// never a top-level predicate, and reads back the same.
    func testRoundTripWritesNoTopLevelPredicate() throws {
        let keyless = Indicator(name: "Opens", description: "", symbol: "star", color: .red,
                                rule: .threshold(IndicatorThreshold(predicate: "event.open != nil", matches: 5,
                                                                    within: 10)))
        let shipped = try JSONDecoder().decode(Indicator.self, from: Data(Self.packEntry.utf8))
        for (indicator, keys) in [(keyless, ["predicate", "matches", "within", "by"]),
                                  (shipped, ["predicate", "matches", "within", "by", "suppress"])] {
            let data = try JSONEncoder().encode(indicator)
            let object = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
            XCTAssertEqual(object["kind"] as? String, "threshold")
            XCTAssertNil(object["predicate"])
            XCTAssertNil(object["sequence"])
            let threshold = try XCTUnwrap(object["threshold"] as? [String: Any])
            XCTAssertEqual(Set(threshold.keys), Set(keys))
            XCTAssertEqual(try JSONDecoder().decode(Indicator.self, from: data), indicator)
        }
        let written = try JSONSerialization.jsonObject(with: JSONEncoder().encode(keyless)) as? [String: Any]
        let threshold = written?["threshold"] as? [String: Any]
        XCTAssertEqual(threshold?["by"] as? [String], [])
        XCTAssertNil(threshold?["suppress"])
    }

    /// A threshold without `by` counts every match together, and one without `suppress` counts again at once. One
    /// without its predicate, count or window, or with a `suppress` that isn't seconds, isn't read.
    func testDefaultsAndRefusals() throws {
        let bare = #"{"predicate": "event.open != nil", "matches": 3, "within": 5}"#
        let threshold = try JSONDecoder().decode(IndicatorThreshold.self, from: Data(bare.utf8))
        XCTAssertEqual(threshold.by, [])
        XCTAssertNil(threshold.suppress)
        for json in [#"{"matches": 3, "within": 5}"#, #"{"predicate": "x == 1", "within": 5}"#,
                     #"{"predicate": "x == 1", "matches": 3}"#,
                     #"{"predicate": "x == 1", "matches": 3, "within": 5, "suppress": "5m"}"#] {
            XCTAssertThrowsError(try JSONDecoder().decode(IndicatorThreshold.self, from: Data(json.utf8)), json)
        }
    }

    /// Each way a threshold's shape is wrong is refused, and says why, its limits themselves allowed. Its shape is
    /// checked before its predicate, and the Security Extension says the same of its shape.
    func testShapeProblems() {
        let open = "event.open != nil"
        let fine = [
            IndicatorThreshold(predicate: open, matches: 2, within: 1),
            IndicatorThreshold(predicate: open, matches: 1_000, within: 86_400, by: Self.process, suppress: 86_400),
            IndicatorThreshold(predicate: open, matches: 10, within: 60, suppress: 1),
        ]
        for threshold in fine { XCTAssertNil(threshold.problem, "\(threshold)") }
        /// Eight key paths are allowed, and each is then checked.
        let eight = IndicatorThreshold(predicate: open, matches: 10, within: 60, by: (0..<8).map { "process.f\($0)" })
        XCTAssertTrue(eight.problem?.contains("process.f0") == true, eight.problem ?? "")
        let pid = "process.audit_token.pid"
        let cases: [(IndicatorThreshold, String)] = [
            (.init(predicate: open, matches: 1, within: 60), "A threshold counts 2 to 1000 matches, not 1."),
            (.init(predicate: open, matches: 1_001, within: 60), "A threshold counts 2 to 1000 matches, not 1001."),
            (.init(predicate: open, matches: 10, within: 0),
             "Its window, within, is a second to a day, not 0 seconds."),
            (.init(predicate: open, matches: 10, within: 86_401),
             "Its window, within, is a second to a day, not 86401 seconds."),
            (.init(predicate: open, matches: 10, within: 60, suppress: 0),
             "suppress is a second to a day, not 0 seconds."),
            (.init(predicate: open, matches: 10, within: 60, suppress: 86_401),
             "suppress is a second to a day, not 86401 seconds."),
            (.init(predicate: open, matches: 10, within: 60, by: (0..<9).map { "process.f\($0)" }),
             "by names at most 8 key paths, not 9."),
            (.init(predicate: open, matches: 10, within: 60, by: [pid, pid]), "by names a key path twice."),
        ]
        for (threshold, message) in cases {
            XCTAssertEqual(threshold.problem, message)
            XCTAssertEqual(threshold.sensorProblem, message)
        }
        let unknown = IndicatorThreshold(predicate: open, matches: 10, within: 60, by: ["process.nothing_here"])
        XCTAssertTrue(unknown.problem?.contains("process.nothing_here") == true, unknown.problem ?? "")
        let shapeFirst = IndicatorThreshold(predicate: "event.open != nil AND", matches: 1, within: 60)
        XCTAssertEqual(shapeFirst.problem, "A threshold counts 2 to 1000 matches, not 1.")
    }

    /// A threshold's unusable predicate is its problem, as a rule on one event's is, and the Security Extension
    /// refuses one it can't compile.
    func testPredicateProblems() {
        let broken = IndicatorThreshold(predicate: "event.open != nil AND", matches: 10, within: 60)
        XCTAssertEqual(broken.problem, Indicator.problem(with: broken.predicate))
        XCTAssertNotNil(broken.problem)
        XCTAssertEqual(broken.sensorProblem, IndicatorCompiler.problem(with: broken.predicate)?.description)
        XCTAssertNotNil(broken.sensorProblem)
        let indicator = Indicator(name: "Broken", description: "", symbol: "star", color: .red,
                                  rule: .threshold(broken))
        XCTAssertEqual(indicator.problem, broken.problem)
        XCTAssertEqual(indicator.sensorProblem, broken.sensorProblem)
    }

    /// The summary says the count, the window in its largest whole unit, the keys and any suppression, and a rule's
    /// text is that line, then the predicate.
    func testSummaryAndRuleText() {
        let shipped = IndicatorThreshold(predicate: "event.open != nil", matches: 10, within: 60, by: Self.process)
        XCTAssertEqual(shipped.summary, "10 matches within 1 minute, counted by process.audit_token.pid, "
                       + "process.audit_token.pidversion")
        let cases: [(IndicatorThreshold, String)] = [
            (.init(predicate: "x == 1", matches: 2, within: 90, suppress: 300),
             "2 matches within 90 seconds, suppressed for 5 minutes after a tag"),
            (.init(predicate: "x == 1", matches: 1_000, within: 7_200, suppress: 1),
             "1000 matches within 2 hours, suppressed for 1 second after a tag"),
            (.init(predicate: "x == 1", matches: 3, within: 1, by: ["process.audit_token.pid"], suppress: 86_400),
             "3 matches within 1 second, counted by process.audit_token.pid, suppressed for 24 hours after a tag"),
            (.init(predicate: "x == 1", matches: 3, within: 86_400), "3 matches within 24 hours"),
        ]
        for (threshold, summary) in cases { XCTAssertEqual(threshold.summary, summary) }
        XCTAssertEqual(Indicator.Rule.threshold(shipped).text, shipped.summary + "\nevent.open != nil")
    }

    /// Another predicate replaces a rule on one event's and a threshold's, whose count, window and keys stay, and a
    /// sequence has none to replace.
    func testReplacingThePredicate() throws {
        let threshold = IndicatorThreshold(predicate: "event.open != nil", matches: 10, within: 60, by: Self.process,
                                           suppress: 60)
        var replaced = threshold
        replaced.predicate = "event.exec != nil"
        XCTAssertEqual(Indicator.Rule.threshold(threshold).replacingPredicate(with: "event.exec != nil"),
                       .threshold(replaced))
        XCTAssertEqual(Indicator.Rule.event("x == 1").replacingPredicate(with: "x == 2"), .event("x == 2"))
        let sequence = try JSONDecoder().decode(Indicator.self, from: Data(IndicatorSequenceTests.packEntry.utf8))
        XCTAssertNil(sequence.rule.replacingPredicate(with: "x == 2"))
    }

    /// A saved set keeps a threshold someone added, and writes it back as it was.
    func testSavedSetKeepsAThreshold() throws {
        let indicator = try JSONDecoder().decode(Indicator.self, from: Data(Self.packEntry.utf8))
        let saved = SavedIndicators([indicator] + Indicator.defaults)
        let read = try XCTUnwrap(SavedIndicators(data: try XCTUnwrap(saved.encoded())))
        XCTAssertEqual(read.undecodableCount, 0)
        XCTAssertEqual(read.indicators.first, indicator)
    }
}
