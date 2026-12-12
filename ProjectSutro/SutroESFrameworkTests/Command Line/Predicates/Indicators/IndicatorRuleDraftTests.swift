//
//  IndicatorRuleDraftTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Rule drafts
/// Pins the editor's rule draft: opening and closing changes no rule, byte for byte, looking at another kind changes
/// nothing, each kind is seeded from the predicate of the one opened, a re-spelled predicate is an edit, the predicate
/// in focus, and which kinds the Security Extension lets the editor pick.
final class IndicatorRuleDraftTests: XCTestCase {
    typealias Step = IndicatorSequence.Step
    typealias Join = IndicatorSequence.Join

    static let exec = "event.exec != nil"
    static let open = "event.open != nil"
    /// A predicate whose constant is NFD, which `String`'s `==` takes as its NFC spelling.
    static let decomposed = "event.exec.target.path == \"/Applications/Cafe\u{301}.app\""
    /// The same predicate with its constant NFC.
    static let composed = "event.exec.target.path == \"/Applications/Caf\u{E9}.app\""
    /// A process's audit token, as the seeds count and tie by it.
    static let process = ["process.audit_token.pid", "process.audit_token.pidversion"]
    /// A Security Extension that runs every kind.
    static let runsAll: (Indicator.Rule.Kind) -> Bool = { _ in true }

    /// The pack's sequence: a Mach-O written, then made executable, the second step joined to the first.
    static func packSequence() throws -> Indicator.Rule {
        try JSONDecoder().decode(Indicator.self, from: Data(IndicatorSequenceTests.packEntry.utf8)).rule
    }

    /// The pack's threshold: ten opens by one process within a minute.
    static func packThreshold() throws -> Indicator.Rule {
        try JSONDecoder().decode(Indicator.self, from: Data(IndicatorThresholdTests.packEntry.utf8)).rule
    }

    /// Rules of each kind, usable or not: the pack's, every one Mac Monitor ships, NFD constants, joins that name a
    /// later step, no step, their own step or one of two steps of a name, and counts, windows and keys past their
    /// limits.
    static func rules() throws -> [Indicator.Rule] {
        let broken = IndicatorSequence(order: .ordered, within: 0, by: process + process, atLeast: 5, steps: [
            Step(name: "a", predicate: decomposed, join: [Join(field: "target_path", step: "c", stepField: "path")]),
            Step(name: "a", predicate: "", join: [Join(field: "x", step: "missing", stepField: "y"),
                                                  Join(field: "target_path", step: "a", stepField: "target_path")]),
            Step(name: "c", predicate: exec, join: [Join(field: "f", step: "c", stepField: "f")]),
        ])
        let empty = IndicatorSequence(order: .unordered, within: 5, by: [], atLeast: 1, steps: [])
        let threshold = IndicatorThreshold(predicate: decomposed, matches: 0, within: -1, by: ["", ""], suppress: 0)
        return [.event(exec), .event(""), .event(decomposed), try packSequence(), try packThreshold(),
                .sequence(broken), .sequence(empty), .threshold(threshold)] + Indicator.defaults.map(\.rule)
    }

    /// - Parameter rule: A rule.
    /// - Returns: An indicator with it, encoded with sorted keys.
    static func encoded(_ rule: Indicator.Rule) throws -> Data {
        let id = try XCTUnwrap(UUID(uuidString: "6F1C2E8A-0B4D-4F3A-9E21-7C5D8B6A4F10"))
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return try encoder.encode(Indicator(id: id, name: "Rule", description: "", symbol: "star", color: .red,
                                            rule: rule))
    }

    /// - Parameter draft: A draft whose kind is a sequence.
    /// - Returns: The sequence its rule is.
    static func sequence(of draft: IndicatorRuleDraft) throws -> IndicatorSequence {
        guard case .sequence(let sequence) = draft.rule else { throw XCTSkip("Not a sequence: \(draft.rule)") }
        return sequence
    }

    /// Every rule, opened and closed, is the rule it was, its kind and its bytes the same.
    func testOpeningAndClosingChangesNothing() throws {
        for rule in try Self.rules() {
            let draft = IndicatorRuleDraft(rule)
            XCTAssertEqual(draft.kind, rule.kind)
            XCTAssertEqual(draft.openedKind, rule.kind)
            XCTAssertEqual(draft.rule, rule)
            XCTAssertEqual(try Self.encoded(draft.rule), try Self.encoded(rule), rule.text)
        }
    }

    /// Picking the other kinds, in either order or twice, then the kind opened, leaves the rule as it was.
    func testLookingAtOtherKindsChangesNothing() throws {
        for rule in try Self.rules() {
            let others = Indicator.Rule.Kind.allCases.filter { $0 != rule.kind }
            for path in [others, others.reversed(), others + others] {
                var draft = IndicatorRuleDraft(rule)
                for kind in path {
                    XCTAssertTrue(draft.select(kind, runs: Self.runsAll))
                    XCTAssertEqual(draft.kind, kind)
                    XCTAssertEqual(draft.rule.kind, kind)
                }
                XCTAssertTrue(draft.select(rule.kind, runs: Self.runsAll))
                XCTAssertEqual(try Self.encoded(draft.rule), try Self.encoded(rule), rule.text)
            }
        }
    }

    /// A rule on one event seeds a threshold that's ready to use, ten matches by one process within a minute, and a
    /// sequence whose first step is its predicate and whose second is left to write.
    func testAnEventPredicateSeedsTheOtherKinds() throws {
        var draft = IndicatorRuleDraft(.event(Self.open))
        XCTAssertTrue(draft.select(.threshold, runs: Self.runsAll))
        XCTAssertEqual(draft.rule, .threshold(IndicatorThreshold(predicate: Self.open, matches: 10, within: 60,
                                                                 by: Self.process)))
        XCTAssertNil(draft.threshold.problem)
        XCTAssertNil(draft.threshold.sensorProblem)

        XCTAssertTrue(draft.select(.sequence, runs: Self.runsAll))
        let sequence = try Self.sequence(of: draft)
        XCTAssertEqual(sequence, IndicatorSequence(order: .ordered, within: 60, by: Self.process, atLeast: 2, steps: [
            Step(name: "step_1", predicate: Self.open), Step(name: "step_2", predicate: ""),
        ]))
        XCTAssertNil(sequence.shapeProblem)
        XCTAssertEqual(sequence.problem, "The step step_2: The predicate is empty.")
        XCTAssertEqual(Indicator.problem(with: " \n\t"), "The predicate is empty.")
    }

    /// A step's predicate seeds the others, the step last edited's, and a threshold's does too.
    func testAStepOrThresholdPredicateSeedsTheOthers() throws {
        var draft = IndicatorRuleDraft(try Self.packSequence())
        let executable = draft.steps[1].id
        draft[step: executable].predicate = Self.open
        XCTAssertTrue(draft.select(.threshold, runs: Self.runsAll))
        XCTAssertEqual(draft.threshold.predicate, Self.open)
        XCTAssertTrue(draft.select(.event, runs: Self.runsAll))
        XCTAssertEqual(draft.rule, .event(Self.open))

        let threshold = try Self.packThreshold()
        var opened = IndicatorRuleDraft(threshold)
        XCTAssertTrue(opened.select(.event, runs: Self.runsAll))
        XCTAssertEqual(opened.rule, .event("event.open != nil"))
        XCTAssertTrue(opened.select(.sequence, runs: Self.runsAll))
        XCTAssertEqual(try Self.sequence(of: opened).steps.map(\.predicate), ["event.open != nil", ""])
    }

    /// A kind nobody has edited is seeded again from the latest predicate each time it's picked. One that's been
    /// edited keeps its edits, and so does the kind opened.
    func testAnUneditedSeedFollowsAndAnEditedKindStays() throws {
        var draft = IndicatorRuleDraft(.event(Self.open))
        draft.select(.threshold, runs: Self.runsAll)
        draft.select(.event, runs: Self.runsAll)
        draft.predicate = Self.exec
        draft.select(.threshold, runs: Self.runsAll)
        XCTAssertEqual(draft.threshold.predicate, Self.exec)

        draft.threshold.matches = 20
        draft.select(.event, runs: Self.runsAll)
        draft.predicate = Self.decomposed
        draft.select(.threshold, runs: Self.runsAll)
        XCTAssertEqual(draft.rule, .threshold(IndicatorThreshold(predicate: Self.exec, matches: 20, within: 60,
                                                                 by: Self.process)))

        var sequence = IndicatorRuleDraft(try Self.packSequence())
        sequence.select(.event, runs: Self.runsAll)
        sequence.predicate = Self.exec
        sequence.select(.sequence, runs: Self.runsAll)
        XCTAssertEqual(sequence.rule, try Self.packSequence())
    }

    /// A kind whose predicate is only re-spelled, NFC to NFD, is edited: it keeps the new bytes, and isn't seeded
    /// again when it's picked after another kind's predicate changes. A predicate's `==` compares bytes.
    func testARespelledPredicateIsAnEdit() throws {
        var threshold = IndicatorRuleDraft(.event(Self.composed))
        threshold.select(.threshold, runs: Self.runsAll)
        threshold[predicate: .threshold] = Self.decomposed
        threshold.select(.event, runs: Self.runsAll)
        threshold.predicate = Self.open
        threshold.select(.threshold, runs: Self.runsAll)
        XCTAssertTrue(threshold.threshold.predicate.utf8.elementsEqual(Self.decomposed.utf8), threshold.rule.text)

        var event = IndicatorRuleDraft(.threshold(IndicatorThreshold(predicate: Self.composed, matches: 5, within: 60)))
        event.select(.event, runs: Self.runsAll)
        event[predicate: .event] = Self.decomposed
        event.select(.threshold, runs: Self.runsAll)
        event.threshold.predicate = Self.open
        event.select(.event, runs: Self.runsAll)
        XCTAssertTrue(event.predicate.utf8.elementsEqual(Self.decomposed.utf8), event.rule.text)
        XCTAssertNotEqual(try Self.encoded(event.rule), try Self.encoded(.event(Self.composed)))
    }

    /// The predicate in focus is a rule on one event's or a threshold's, or a sequence's step last edited, else its
    /// first. It's where Start from an Event writes, and the editor's list of steps selects it. Deleting the
    /// step in focus puts the step before it in focus.
    func testTheStepLastEditedIsInFocus() throws {
        var draft = IndicatorRuleDraft(try Self.packSequence())
        let (write, executable) = (draft.steps[0].id, draft.steps[1].id)
        XCTAssertEqual(draft.focusedStepID, write)
        XCTAssertEqual(draft.focus, .step(write))

        draft[step: executable].name = "made_executable"
        XCTAssertEqual(draft.focus, .step(executable))
        draft.focusedStepID = write
        XCTAssertEqual(draft.focus, .step(write))
        draft[predicate: .step(executable)] = Self.exec
        XCTAssertEqual(draft.focus, .step(executable))
        XCTAssertEqual(draft[predicate: .step(executable)], Self.exec)
        XCTAssertEqual(try Self.sequence(of: draft).steps[1].predicate, Self.exec)

        /// Writing a step the same leaves the focus where it is.
        draft.focusedStepID = write
        draft[step: executable] = draft[step: executable]
        XCTAssertEqual(draft.focus, .step(write))

        draft.addStep()
        let third = draft.steps[2].id
        XCTAssertEqual(draft.focus, .step(third))
        XCTAssertNotNil(draft.deleteStep(third))
        XCTAssertEqual(draft.focus, .step(executable))

        draft.select(.threshold, runs: Self.runsAll)
        XCTAssertEqual(draft.focus, .threshold)
        draft[predicate: .threshold] = Self.open
        XCTAssertEqual(draft.threshold.predicate, Self.open)
        draft.select(.event, runs: Self.runsAll)
        XCTAssertEqual(draft.focus, .event)
        draft[predicate: .event] = Self.exec
        XCTAssertEqual(draft.rule, .event(Self.exec))

        let empty = IndicatorRuleDraft(.sequence(IndicatorSequence(order: .ordered, within: 5, steps: [])))
        XCTAssertNil(empty.focus)
        XCTAssertNil(empty.focusedStepID)
    }

    /// A kind the Security Extension doesn't run can't be picked, and one line says why, naming every kind it can't
    /// run. The kind opened can always be picked again, so looking away from it never traps the editor.
    func testAKindTheSecurityExtensionDoesntRunCantBePicked() throws {
        var draft = IndicatorRuleDraft(.event(Self.open))
        XCTAssertNil(draft.kindNotice(runs: Self.runsAll))
        let release32: (Indicator.Rule.Kind) -> Bool = { $0.since <= ReleaseVersion(3, 2, 0) }
        XCTAssertFalse(draft.canPick(.threshold, runs: release32))
        XCTAssertFalse(draft.select(.threshold, runs: release32))
        XCTAssertEqual(draft.kind, .event)
        XCTAssertEqual(draft.kindNotice(runs: release32), """
            The Security Extension is older than 3.4, so it can't run thresholds. Update the Security Extension to \
            use them.
            """)
        XCTAssertTrue(draft.select(.sequence, runs: release32))

        let release31: (Indicator.Rule.Kind) -> Bool = { $0.since <= ReleaseVersion(3, 1, 0) }
        XCTAssertEqual(draft.kindNotice(runs: release31), """
            The Security Extension is older than 3.4, so it can't run sequences and thresholds. Update the Security \
            Extension to use them.
            """)

        var threshold = IndicatorRuleDraft(try Self.packThreshold())
        XCTAssertTrue(threshold.canPick(.threshold, runs: release31))
        XCTAssertTrue(threshold.select(.event, runs: release31))
        XCTAssertFalse(threshold.select(.sequence, runs: release31))
        XCTAssertTrue(threshold.select(.threshold, runs: release31))
        XCTAssertEqual(threshold.rule, try Self.packThreshold())
        XCTAssertEqual(threshold.kindNotice(runs: release31), """
            The Security Extension is older than 3.2, so it can't run sequences. Update the Security Extension to \
            use them.
            """)
    }

    /// The kinds' plural names, as the notice lists them.
    func testKindsInThePlural() {
        XCTAssertEqual(Indicator.Rule.Kind.allCases.map(\.plural), ["rules on one event", "sequences", "thresholds"])
    }

    /// A sequence whose step in focus is empty seeds the other kinds from its first written step.
    func testAnEmptyFocusedStepDoesNotSeed() throws {
        let sequence = IndicatorSequence(order: .ordered, within: 60, by: Self.process, atLeast: 2, steps: [
            Step(name: "step_1", predicate: Self.open), Step(name: "step_2", predicate: ""),
        ])
        var draft = IndicatorRuleDraft(.sequence(sequence))
        draft.focusedStepID = draft.steps[1].id
        XCTAssertEqual(draft.focus, .step(draft.steps[1].id))
        XCTAssertTrue(draft.select(.threshold, runs: Self.runsAll))
        XCTAssertEqual(draft.threshold.predicate, Self.open)

        var event = IndicatorRuleDraft(.sequence(sequence))
        event.focusedStepID = event.steps[1].id
        XCTAssertTrue(event.select(.event, runs: Self.runsAll))
        XCTAssertEqual(event.rule, .event(Self.open))
    }

    /// With nothing written, every kind is seeded empty.
    func testNothingWrittenSeedsEmpty() throws {
        var draft = IndicatorRuleDraft(.event(""))
        XCTAssertTrue(draft.select(.threshold, runs: Self.runsAll))
        XCTAssertEqual(draft.threshold.predicate, "")
        XCTAssertTrue(draft.select(.sequence, runs: Self.runsAll))
        XCTAssertEqual(try Self.sequence(of: draft).steps.map(\.predicate), ["", ""])
    }

    /// A new indicator's kind, opened with nothing written, is seeded from a step written later, and so is the kind
    /// picked after it, whichever way the editor gets there.
    func testTheKindOpenedEmptyIsSeededOnceSomethingIsWritten() throws {
        var draft = IndicatorRuleDraft(.event(""))
        XCTAssertTrue(draft.select(.sequence, runs: Self.runsAll))
        draft[predicate: .step(draft.steps[0].id)] = Self.open
        XCTAssertTrue(draft.select(.event, runs: Self.runsAll))
        XCTAssertEqual(draft.rule, .event(Self.open))
        XCTAssertTrue(draft.select(.threshold, runs: Self.runsAll))
        XCTAssertEqual(draft.threshold.predicate, Self.open)
    }
}
