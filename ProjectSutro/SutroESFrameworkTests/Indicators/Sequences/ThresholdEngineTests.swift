//
//  ThresholdEngineTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Thresholds
/// Pins how the Security Extension counts a threshold's matches
/// (``SequenceChains/advanceThreshold(_:at:capacity:_:)``): only the match that reaches the count is tagged, each `by`
/// key counts apart, the window, a match a lane hands over late, a burst that opens a key, what `suppress` does, a
/// key that lives a month, the clock going back, forgetting, a changed threshold's table, a keyless key's line, and the
/// budget's share.
/// Every match is the download fixture's write, at its recorded time since 2001 plus an offset.
final class ThresholdEngineTests: XCTestCase {
    /// The process that writes, by its pid and pid version.
    private static let byProcess = ["process.audit_token.pid", "process.audit_token.pidversion"]

    /// The download's write.
    private var write: Message!

    /// Read the download's write.
    ///
    /// - Throws: The error reading it.
    override func setUpWithError() throws {
        write = try recordedEvents(SequenceEngineTests.download)[0]
    }

    /// - Parameters:
    ///   - matches: How many matches tag an event.
    ///   - within: The window, in seconds.
    ///   - by: The keys it counts by.
    ///   - suppress: How many seconds a key stays quiet once it tags, or `nil` to count again at once.
    ///   - predicate: What each match matches.
    ///   - id: Its identity.
    /// - Returns: An indicator whose rule is a threshold, on written files by default.
    private func threshold(_ matches: Int, within: Int = 1, by: [String] = byProcess,
                           suppress: Int? = nil,
                           predicate: String = SequenceEngineTests.written.predicate,
                           id: UUID = UUID()) -> Indicator {
        Indicator(id: id, name: "Writes", description: "", symbol: "star", color: .blue,
                  rule: .threshold(IndicatorThreshold(predicate: predicate, matches: matches, within: within, by: by,
                                                      suppress: suppress)))
    }

    /// - Parameters:
    ///   - offsets: Each write's time, in seconds after the recorded one.
    ///   - process: 0 for the recorded process, another number for another process.
    /// - Returns: The writes.
    private func writes(at offsets: [Double], process: Int32 = 0) -> [Message] {
        offsets.map { offset in
            var message = moved(write, by: offset)
            message.process.audit_token?.pidversion += process
            return message
        }
    }

    /// A threshold's predicate that execs and written files both match.
    private static let eitherPredicate = "event.exec != nil OR " + SequenceEngineTests.written.predicate

    /// - Returns: An exec, from the process lane, at a time relative to the recorded write's.
    /// - Throws: The error reading eslogger's exec.
    private func lateExec() throws -> (Double) -> Message {
        let exec = try importRecord(try esloggerExec(parent: (1, 1)))
        return { offset in
            var message = exec
            message.message_darwin_time = self.write.message_darwin_time + offset
            return message
        }
    }

    /// - Parameters:
    ///   - indicator: A threshold's indicator.
    ///   - messages: The events, in the order a lane hands them over.
    /// - Returns: The lines, from 1, a set of it alone tags.
    private func tagged(_ indicator: Indicator, _ messages: [Message]) -> [Int] {
        matchingLines(CompiledIndicators([indicator]), messages, matching: indicator.id)
    }

    /// Ten writes tag only the tenth, whose hit says what that write matched, as a rule on one event's would. Nine
    /// tag nothing. Once tagged, the key starts over and holds nothing.
    func testOnlyTheMatchThatReachesTheCountIsTagged() throws {
        let ten = threshold(10, within: 60)
        let offsets = (0..<10).map { Double($0) / 10 }
        XCTAssertEqual(tagged(ten, writes(at: offsets)), [10])
        XCTAssertEqual(tagged(ten, writes(at: Array(offsets.prefix(9)))), [])
        let compiled = CompiledIndicators([ten]), events = writes(at: offsets)
        var values = MessageValueCache()
        for event in events.dropLast() { XCTAssertEqual(compiled.hits(for: event, values: &values), []) }
        let hit = try XCTUnwrap(compiled.hits(for: events[9], values: &values).first)
        let single = ownIndicator("Write", SequenceEngineTests.written.predicate)
        let alone = try XCTUnwrap(CompiledIndicators([single]).hits(for: events[9], values: &values).first)
        XCTAssertEqual(hit.id, ten.id)
        XCTAssertEqual(hit.name, ten.name)
        XCTAssertNotNil(hit.matched)
        XCTAssertEqual(hit.matched, alone.matched)
        XCTAssertEqual(compiled.openChains, 0)
    }

    /// Two processes' writes, interleaved, count apart: each one's third is tagged. With no `by`, every write on the
    /// Mac is one count.
    func testEachKeyCountsApart() {
        let interleaved = zip(writes(at: [0, 0.2, 0.4]), writes(at: [0.1, 0.3, 0.5], process: 1)).flatMap { [$0, $1] }
        XCTAssertEqual(tagged(threshold(3, within: 60), interleaved), [5, 6])
        XCTAssertEqual(tagged(threshold(3, within: 60, by: []), interleaved), [3, 6])
    }

    /// Three matches tag only within the window, which slides: spread past a second, none is tagged, and a later
    /// match tags once the window around it holds three again. Exactly a window apart is too far.
    func testMatchesSpreadPastTheWindowDontTag() {
        let three = threshold(3)
        XCTAssertEqual(tagged(three, writes(at: [0, 0.5, 0.99])), [3])
        XCTAssertEqual(tagged(three, writes(at: [0, 0.5, 1])), [])
        XCTAssertEqual(tagged(three, writes(at: [0, 0.5, 1.07])), [])
        XCTAssertEqual(tagged(three, writes(at: [0, 0.5, 1.07, 1.2])), [4])
    }

    /// An exec handed over late, from the process lane, 0.3 seconds before the write that opened the key, counts at its
    /// own time, in a bucket before the first. One 0.99 seconds before is in a bucket that isn't held, and is dropped:
    /// rounding its bucket toward zero rather than down would count it with a write more than a window after it.
    func testALateMatchFromAnotherLaneCounts() throws {
        let either = threshold(3, by: [], predicate: Self.eitherPredicate)
        let late = try lateExec()
        let first = writes(at: [0])[0], next = writes(at: [0.1])[0]
        XCTAssertEqual(tagged(either, [first, late(-0.3), next]), [3])
        XCTAssertEqual(tagged(either, [first, next]), [])
        XCTAssertEqual(tagged(either, [first, late(-0.99), writes(at: [0.06])[0]]), [], "1.05 seconds apart")
        XCTAssertEqual(tagged(either, [first, late(-30), next]), [])
    }

    /// A match handed over late that reaches the count is tagged, suppressed or not: the matches after it, in buckets
    /// after its own, are counted with it, as all three are within 0.4 seconds.
    func testALateMatchThatReachesTheCountIsTagged() throws {
        let late = try lateExec()
        let first = writes(at: [0])[0], next = writes(at: [0.1])[0]
        for suppress in [nil, 1, 600] {
            let either = threshold(3, by: [], suppress: suppress, predicate: Self.eitherPredicate)
            XCTAssertEqual(tagged(either, [first, next, late(-0.3)]), [3], "\(String(describing: suppress))")
            XCTAssertEqual(tagged(either, [first, next, late(-0.99)]), [], "\(String(describing: suppress)): 1.09 s")
        }
    }

    /// A burst of the count that opens a key is always caught, however much of the window it spreads over, as the key's
    /// first match anchors its buckets. A burst on a key that's already counting, spread over its oldest bucket, can be
    /// missed: here 0.6, 1.55 and 1.58 are within a second, but the first is in the bucket that fell out.
    func testABurstThatOpensAKeyIsAlwaysCaught() {
        for matches in [2, 10, 100] {
            for spread in [0.01, 0.5, 0.9, 0.999] {
                let offsets = (0..<matches).map { Double($0) * spread / Double(matches - 1) }
                XCTAssertEqual(tagged(threshold(matches), writes(at: offsets)), [matches], "\(matches) in \(spread)")
            }
        }
        let day = (0..<10).map { Double($0) * 86_399 / 9 }
        XCTAssertEqual(tagged(threshold(10, within: 86_400), writes(at: day)), [10])
        XCTAssertEqual(tagged(threshold(3), writes(at: [0, 0.6, 1.55, 1.58])), [], "A burst on a counting key")
    }

    /// With `suppress`, the key's matches are dropped until it has passed since the tagged one, a match handed over
    /// late from that time included, then counted afresh. When the tagged match came late, it runs from the key's
    /// latest match instead: from 0.5 here, so the four matches before 1.5 are dropped.
    func testSuppressDropsMatchesUntilItPasses() {
        let offsets = [0, 0.1, 0.2, 0.5, 0.15, 1.1, 1.25, 1, 1.3, 1.35]
        XCTAssertEqual(tagged(threshold(3, suppress: 1), writes(at: offsets)), [3, 10])
        XCTAssertEqual(tagged(threshold(3, suppress: 1), writes(at: [0, 0.1, 0.2, 1.21, 1.22, 1.23])), [3, 6])
        let lateTag = [0, 0.01, 0.5, 0.02, 1.2, 1.3, 1.4, 1.45, 1.5, 1.6, 1.7, 1.8]
        XCTAssertEqual(tagged(threshold(4, suppress: 1), writes(at: lateTag)), [4, 12])
    }

    /// `suppress` runs on its own length, not the window's. Shorter than a 10 second window, the key counts again
    /// after a second. Longer than a one second window, the key is kept quiet past the window, for the whole 30
    /// seconds, though nothing has counted for longer than a window and 10 seconds of lateness.
    func testSuppressKeepsItsOwnLength() {
        let short = [0, 0.1, 0.2, 0.5, 0.6, 0.7, 1.3, 1.4, 1.5]
        XCTAssertEqual(tagged(threshold(3, within: 10), writes(at: short)), [3, 6, 9])
        XCTAssertEqual(tagged(threshold(3, within: 10, suppress: 1), writes(at: short)), [3, 9])
        let long = [0, 0.1, 0.2, 20, 20.1, 20.2, 30.3, 30.4, 30.5]
        XCTAssertEqual(tagged(threshold(3, within: 1), writes(at: long)), [3, 6, 9])
        XCTAssertEqual(tagged(threshold(3, within: 1, suppress: 30), writes(at: long)), [3, 9])
    }

    /// A tag starts the key over: 25 matches of a count of 10 tag the 10th and the 20th.
    func testRestartStartsOver() {
        let offsets = (0..<25).map { Double($0) / 10 }
        XCTAssertEqual(tagged(threshold(10, within: 60), writes(at: offsets)), [10, 20])
    }

    /// A key matched 0.9 seconds apart for 30 days, on a one second window, never reaches 1,000 and keeps the bucket
    /// grid its first match set: each bucket is worked out in `Double` from that origin, so none is misfiled a month
    /// on. The last two are 14 buckets apart, so both are held, and a match past the window then starts it over.
    func testAKeyLivesAMonthWithoutMisfilingABucket() throws {
        let compiled = CompiledIndicators([threshold(1_000, by: [])])
        let program = compiled.sequences[0].table.program
        var values = MessageValueCache()
        let keys = try XCTUnwrap(EventKeys(program, mask: 1, write, values: &values))
        let start = write.message_darwin_time.timeIntervalSinceReferenceDate
        let count = 30 * 86_400 * 10 / 9
        var chains = SequenceChains(), tags = 0, time = start
        for index in 0..<count {
            time = start + Double(index) * 0.9
            chains.observe(time)
            if chains.advanceThreshold(keys, at: time, capacity: 1, program) { tags += 1 }
        }
        XCTAssertEqual(tags, 0)
        XCTAssertEqual(chains.waiting.entries.values.map(\.first), [start], "The origin never moved")
        XCTAssertEqual(chains.waiting.entries.values.map { Int($0.counts.wrappedSum()) }, [2])
        chains.observe(time + 1.05)
        XCTAssertFalse(chains.advanceThreshold(keys, at: time + 1.05, capacity: 1, program))
        XCTAssertEqual(chains.waiting.entries.values.map(\.first), [time + 1.05])
        XCTAssertEqual(chains.waiting.entries.values.map { Int($0.counts.wrappedSum()) }, [1])
    }

    /// An event more than 5 minutes behind the latest means the clock went back: the counts are forgotten, and
    /// counting starts over at the new time. A match at the old time then finds a key too old to count with.
    func testTheClockGoingBackForgetsCounts() {
        let three = threshold(3)
        let compiled = CompiledIndicators([three])
        XCTAssertEqual(matchingLines(compiled, writes(at: [0, 0.1, -400, -399.9, -399.8]), matching: three.id), [5])
        XCTAssertEqual(compiled.sequences[0].table.clockResets, 1)
        XCTAssertEqual(tagged(three, writes(at: [0, 0.1, -400, 0.2])), [])
        XCTAssertEqual(tagged(three, writes(at: [0, 0.1, 0.2])), [3])
    }

    /// Forgetting a set's chains, as `macmonitor indicators test` does before each recording, forgets its counts.
    func testForgettingChainsForgetsCounts() {
        let three = threshold(3, within: 60)
        let compiled = CompiledIndicators([three]), events = writes(at: [0, 0.1, 0.2, 0.3, 0.4])
        XCTAssertEqual(matchingLines(compiled, Array(events.prefix(2)), matching: three.id), [])
        XCTAssertEqual(compiled.openChains, 1)
        compiled.forgetChains()
        XCTAssertEqual(compiled.openChains, 0)
        XCTAssertEqual(matchingLines(compiled, Array(events.dropFirst(2)), matching: three.id), [3])
    }

    /// A set made from the same threshold keeps its table and counts, so the tenth match after it is tagged. A
    /// threshold whose count or `suppress` changed gets a fresh table, in the set and in a session, with its new
    /// program, so the nine counted before are forgotten.
    func testAChangedThresholdGetsAFreshTable() {
        let id = UUID(), ten = threshold(10, within: 60, id: id)
        let nine = writes(at: (0..<9).map { Double($0) / 10 }), tenth = writes(at: [0.9])
        let old = CompiledIndicators([ten])
        XCTAssertEqual(matchingLines(old, nine, matching: id), [])
        let same = CompiledIndicators([ten], reusing: old)
        XCTAssertTrue(same.sequences[0].table === old.sequences[0].table)
        XCTAssertEqual(matchingLines(same, tenth, matching: id), [1])
        for changed in [threshold(20, within: 60, id: id), threshold(10, within: 60, suppress: 60, id: id)] {
            let previous = CompiledIndicators([ten]), chains = SessionChains(for: previous)
            XCTAssertEqual(matchingLines(previous, nine, matching: id), [])
            let new = CompiledIndicators([changed], reusing: previous)
            XCTAssertFalse(new.sequences[0].table === previous.sequences[0].table)
            XCTAssertFalse(SessionChains(for: new, reusing: chains).tables[0] === chains.tables[0])
            guard case .threshold(let rule) = changed.rule else { return XCTFail("Not a threshold") }
            XCTAssertEqual(new.sequences[0].table.program.threshold?.matches, rule.matches)
            XCTAssertEqual(new.sequences[0].table.program.threshold?.suppress, rule.suppress.map(Double.init))
            XCTAssertEqual(matchingLines(new, tenth, matching: id), [])
        }
    }

    /// A key without `by`, kept on every match, rebuilds its line only once 64 stale places pile up, not every few
    /// matches, as a table with room for one key would otherwise.
    func testAKeylessKeysLineIsRebuiltRarely() {
        let hundred = threshold(100, within: 60, by: [])
        let compiled = CompiledIndicators([hundred]), table = compiled.sequences[0].table
        let events = writes(at: (0..<99).map { Double($0) / 100 })
        XCTAssertEqual(matchingLines(compiled, Array(events.prefix(50)), matching: hundred.id), [])
        XCTAssertEqual(table.count, 1)
        XCTAssertEqual(table.lineLength, 50)
        XCTAssertEqual(matchingLines(compiled, Array(events.dropFirst(50)), matching: hundred.id), [])
        XCTAssertLessThanOrEqual(table.lineLength, 2 * table.count + 65)
    }

    /// Only tables that hold a key for each `by` value share the chain budget: a threshold without `by` holds one key,
    /// with a capacity of one, so a hundred of them leave a sequence its whole budget. Three thresholds counted by
    /// process take their shares. The sequences' pins are unchanged (``SequenceEngineEdgeTests``).
    func testOnlyKeyedTablesShareTheBudget() {
        let sequence = sequenceIndicator(SequenceEngineTests.ordered())
        let keyless = (0..<100).map { _ in threshold(3, within: 60, by: []) }
        let keyed = (0..<3).map { _ in threshold(3, within: 60) }
        let lone = CompiledIndicators([sequence] + keyless)
        XCTAssertEqual(lone.chainShare, SequenceTable.totalChains)
        XCTAssertEqual(SessionChains(for: lone).share, SequenceTable.totalChains)
        XCTAssertEqual(SessionChains(for: lone, budget: SessionChains.streamBudget).share, SessionChains.streamBudget)
        let shared = CompiledIndicators([sequence] + keyless + keyed)
        XCTAssertEqual(shared.chainShare, SequenceTable.totalChains / 4)
        XCTAssertEqual(SessionChains(for: shared).share, SequenceTable.totalChains / 4)
        let one = threshold(100, within: 60, by: [])
        let compiled = CompiledIndicators([one])
        let processes = (0..<5).flatMap { writes(at: [Double($0) / 10], process: Int32($0)) }
        XCTAssertEqual(matchingLines(compiled, processes, matching: one.id), [])
        XCTAssertEqual(compiled.openChains, 1)
        XCTAssertEqual(compiled.sequences[0].table.evictions, 0)
    }
}
