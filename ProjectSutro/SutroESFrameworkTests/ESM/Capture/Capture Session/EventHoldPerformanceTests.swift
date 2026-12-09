//
//  EventHoldPerformanceTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Holding stamped events
/// Times how long a lane's hold keeps its lock for each event it sends at once, its line empty: an exec whose stamp
/// deferred a threshold's match, which the hold counts, encodes and emits under its lock, and one the lane encoded
/// itself, which the hold only emits. The lane encodes the event either way, so the CPU is the same. The lock is only
/// contended by a held app's Launch Services answer, a hold that gives up waiting, and closing, which wait at most one
/// such exec's time.
///
/// | Benchmark | Budget |
/// |---|---|
/// | `capture.hold.stamped.exec.threshold` | reported: every exec a match for the Mac, each hundredth tagged |
/// | `capture.hold.encoded.exec` | reported: the same exec, encoded by the lane before the hold |
///
/// Both send the capture benchmarks' exec (`capture.encode.exec`), a millisecond apart. On an M4 Pro with macOS
/// 27.2.1, a stamped exec held the lock 19.1 µs, 16.6 µs of it encoding, and an encoded one 0.013 µs.
final class EventHoldPerformanceTests: PerformanceTestCase {
    /// Events per sample.
    private static let events = 2_000

    /// A threshold every exec matches: a hundred of them on the Mac within a minute.
    private static let execs = Indicator(name: "Execs", description: "", symbol: "star", color: .blue,
                                         rule: .threshold(IndicatorThreshold(predicate: "event.exec != nil",
                                                                             matches: 100, within: 60, by: [])))

    /// Execs stamped deferring the threshold's match, as the process lane stamps them, sent through the hold, which
    /// counts each and encodes it under its lock.
    func testStampedExecThreshold() throws {
        let compiled = CompiledIndicators([Self.execs])
        let stamped = try execs().map { exec -> (Message, ContiguousArray<Int32>) in
            var (message, values) = (exec, MessageValueCache())
            let steps = compiled.stamp(&message, values: &values, deferringSteps: true)
            return (message, steps)
        }
        XCTAssertTrue(stamped.allSatisfy { !$0.1.isEmpty }, "Each exec's match waits for the hold")
        let sent = try send("capture.hold.stamped.exec.threshold", forgetting: compiled) { hold in
            for (message, steps) in stamped { hold.submit(message, stampedWith: compiled, chains: nil, steps: steps) }
        }
        let tagged = try sent.filter { event in
            try JSONDecoder().decode(Message.self, from: event.json).indicators?.hits.contains {
                $0.id == Self.execs.id
            } == true
        }
        XCTAssertEqual(tagged.count, Self.events / 100)
    }

    /// The same execs, encoded before the hold, as a lane encodes an event that defers nothing.
    func testEncodedExec() throws {
        let encoder = StreamingJSONEncoder()
        let encoded = try execs().map { CapturedEvent(json: try encoder.encode($0), eventClass: .process) }
        _ = try send("capture.hold.encoded.exec") { hold in
            for event in encoded { hold.submit(event) }
        }
    }

    /// - Returns: The capture benchmarks' exec, a millisecond apart.
    /// - Throws: The error building it.
    private func execs() throws -> [Message] {
        let exec = try benchmarkExec()
        return (0..<Self.events).map { moved(exec, by: Double($0) / 1_000) }
    }

    /// Time sending events through a fresh hold for each sample, with no lookups, scans or line.
    ///
    /// - Parameters:
    ///   - name: The benchmark's name.
    ///   - compiled: A set whose counts each sample starts without.
    ///   - body: Submits a sample's events to the hold.
    /// - Returns: The events the last sample sent, in order.
    /// - Throws: The error writing the results, or a failure when the hold sent another number of events.
    private func send(_ name: String, forgetting compiled: CompiledIndicators? = nil,
                      _ body: (EventHold) -> Void) throws -> [CapturedEvent] {
        var sent: [CapturedEvent] = []
        sent.reserveCapacity(Self.events)
        try benchmark(name, operations: Self.events, setUp: { () -> EventHold in
            compiled?.forgetChains()
            sent.removeAll(keepingCapacity: true)
            return EventHold(eventClass: .process, upgrader: nil) { sent.append($0) }
        }) { hold in
            body(hold)
            guard sent.count == Self.events else { throw BenchmarkFailure("The hold sent \(sent.count) events") }
        }
        return sent
    }
}
