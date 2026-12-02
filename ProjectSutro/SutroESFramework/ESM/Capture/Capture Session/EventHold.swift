//
//  EventHold.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 10/6/26.
//

import Foundation
import OSLog
import os


// MARK: - Holding events
/// Holds a lane's events that wait for an answer before they're sent, in Endpoint Security's order: an app's exec
/// until Launch Services says who launched it, usually within 250 ms, and a written file's close until its scan with
/// Apple's XProtect rules is done (``FileScanner``).
///
/// Events behind a held one wait so the lane stays in Endpoint Security's order. An answer that takes longer than
/// ``maxWait`` is given up, so a stuck Launch Services read or a slow scan never stops the lane: an exec leaves with
/// the parent it has, and a close with `yara_scan` saying the scanner was busy. A line that grows past ``maxLine``
/// behind held events gives up on the oldest the same way. An event its answer changes is stamped again with the
/// indicators it was admitted with, when a rule or sequence reads what changed
/// (``CompiledIndicators/readsLaunchedByParent``, ``CompiledIndicators/readsYaraScan``), so its verdicts are the
/// ones its record would give.
///
/// **Sequences:** the lane's events advance their sequences as they're sent, not as they're built
/// (``CompiledIndicators/advance(_:steps:values:)``): a held event with the answer it leaves with, and the events
/// behind it after it, so the steps keep Endpoint Security's order. An event that matched a step waits in line
/// unencoded, and is encoded once it has advanced them, with the hits of the chains it completed.
final class EventHold {
    /// The most events held at a time.
    static let defaultMaxHeld = 64
    /// The longest an event is held. Twice the upgrader's last read.
    static let defaultMaxWait: TimeInterval = 0.5
    /// The most events waiting in line behind held ones: the file lane can take thousands a second.
    static let defaultMaxLine = 4096
    static let logger = Logger(subsystem: "com.swiftlydetecting.agent.securityextension",
                               category: "EventHold")

    /// An event stamped and not yet sent, whose sequence steps advance when it's sent.
    private struct Stamped {
        var message: Message
        /// The set it was stamped with.
        let indicators: CompiledIndicators?
        /// The session's chains for the set's sequences, or `nil` for the set's own.
        let chains: SessionChains?
        /// The sequence steps it matched.
        var steps: ContiguousArray<Int32>
    }

    /// An event waiting on its answer.
    private final class Held {
        var event: Stamped
        var isSettled = false
        /// Did its answer change it?
        var isChanged = false
        /// Does a set read what the answer changes, so the event is stamped again?
        let reads: (CompiledIndicators) -> Bool
        /// What giving up on the answer changes, or `nil` to send it as it is.
        let givingUp: ((inout Message) -> Void)?

        init(_ event: Stamped, reads: @escaping (CompiledIndicators) -> Bool,
             givingUp: ((inout Message) -> Void)? = nil) {
            self.event = event
            self.reads = reads
            self.givingUp = givingUp
        }
    }

    /// An event waiting in line
    private enum Slot {
        case ready(CapturedEvent)
        /// An event that matched a sequence step, not encoded yet, boxed so a slot stays small
        indirect case stamped(Stamped)
        case held(Held)
    }

    /// Only touched under ``state``'s lock
    private struct State {
        /// Waiting events, oldest first
        var line: [Slot] = []
        /// Events held right now
        var held = 0
        var isClosed = false
    }

    let eventClass: EventClass
    let maxHeld: Int
    let maxWait: TimeInterval
    let maxLine: Int
    /// Looks up app execs' launched-by parents. Only the exec lane has one.
    private let upgrader: LaunchedByParentUpgrader?
    private let emit: (CapturedEvent) -> Void
    private let state = OSAllocatedUnfairLock(uncheckedState: State())
    /// Only used under ``state``'s lock
    private let encoder = StreamingJSONEncoder()
    /// The values events are stamped again and advance their sequences with. Only used under ``state``'s lock.
    private var values = MessageValueCache()
    /// The lineage table, which is told who launched an app once Launch Services says.
    private let lineage: ProcessLineage?

    /// - Parameters:
    ///   - eventClass: The lane's event class.
    ///   - upgrader: Looks up each held exec, on the exec lane. `nil` on a lane that holds only scans.
    ///   - maxHeld: The most events held at a time.
    ///   - maxWait: The longest an event is held.
    ///   - maxLine: The most events waiting in line behind held ones.
    ///   - lineage: The table an indicator's ancestor fields are read from as an event is stamped again.
    ///   - emit: Called in order, under the hold's lock.
    init(eventClass: EventClass, upgrader: LaunchedByParentUpgrader?, maxHeld: Int = EventHold.defaultMaxHeld,
         maxWait: TimeInterval = EventHold.defaultMaxWait, maxLine: Int = EventHold.defaultMaxLine,
         lineage: ProcessLineage? = nil, emit: @escaping (CapturedEvent) -> Void) {
        values.lineage = lineage
        self.lineage = lineage
        self.eventClass = eventClass
        self.maxHeld = maxHeld
        self.maxWait = maxWait
        self.maxLine = maxLine
        self.upgrader = upgrader
        self.emit = emit
    }

    /// Should this event be held for Launch Services? Only an app's exec with a target audit token.
    ///
    /// - Parameter message: The event.
    /// - Returns: `true` to pass it to ``hold(_:stampedWith:chains:steps:)``.
    static func holds(_ message: Message) -> Bool {
        guard case .exec(let exec) = message.event, let answer = exec.launched_by_parent else { return false }
        return answer.needsLaunchServices && exec.target.audit_token != nil
    }

    /// Send an event now, or queue it behind any held events.
    ///
    /// - Parameter event: The event.
    func submit(_ event: CapturedEvent) {
        state.withLockUnchecked { state in
            guard !state.isClosed else { return }
            if state.line.isEmpty { return emit(event) }
            state.line.append(.ready(event))
            trim(&state)
        }
    }

    /// Send an event that matched sequence steps now, or queue it behind any held events, and advance its sequences
    /// as it's sent.
    ///
    /// - Parameters:
    ///   - message: The event, stamped deferring its steps
    ///     (``CompiledIndicators/stamp(_:values:chains:deferringSteps:)``).
    ///   - indicators: The set it was stamped with.
    ///   - chains: The session's chains for the set's sequences, or `nil` for the set's own.
    ///   - steps: The steps that stamp handed back.
    func submit(_ message: Message, stampedWith indicators: CompiledIndicators?, chains: SessionChains?,
                steps: ContiguousArray<Int32>) {
        submit(Stamped(message: message, indicators: indicators, chains: chains, steps: steps))
    }

    /// Hold an exec until its lookup finishes.
    ///
    /// - Parameters:
    ///   - message: An exec ``holds(_:)`` accepted.
    ///   - indicators: The set it was stamped with, to stamp it again when Launch Services changes its parent, and
    ///     to advance its sequences with as it's sent.
    ///   - chains: The session's chains for the set's sequences, or `nil` for the set's own.
    ///   - steps: The sequence steps its stamp deferred.
    func hold(_ message: Message, stampedWith indicators: CompiledIndicators? = nil, chains: SessionChains?,
              steps: ContiguousArray<Int32> = []) {
        let event = Stamped(message: message, indicators: indicators, chains: chains, steps: steps)
        guard let upgrader, case .exec(let exec) = message.event, let answer = exec.launched_by_parent,
              let target = exec.target.audit_token else { return submit(event) }
        let held = Held(event, reads: \.readsLaunchedByParent)
        guard enqueue(held) else { return submit(event) }
        let lineage = lineage
        upgrader.lookUp(answer, of: target) { [weak self] better in
            self?.settle(held, with: better.map { better in { message in
                message.setLaunchedByParent(better)
                lineage?.setLauncher(ProcessLineage.launcher(better), of: ProcessKey(target))
            } })
        }
        giveUp(on: held, after: maxWait)
    }

    /// Hold a written file's close or rename until its scan is done.
    ///
    /// - Parameters:
    ///   - message: The close or rename, stamped without its scan.
    ///   - indicators: The set it was stamped with, to stamp it again with its scan, and to advance its sequences
    ///     with as it's sent.
    ///   - chains: The session's chains for the set's sequences, or `nil` for the set's own.
    ///   - steps: The sequence steps its stamp deferred.
    ///   - ticket: Where the scan's answer comes.
    func hold(_ message: Message, stampedWith indicators: CompiledIndicators?, chains: SessionChains?,
              steps: ContiguousArray<Int32>, scan ticket: FileScanTicket) {
        let event = Stamped(message: message, indicators: indicators, chains: chains, steps: steps)
        let held = Held(event, reads: \.readsYaraScan) { message in
            message.setYaraScan(.notScanned(YaraScan.busy))
        }
        guard enqueue(held) else {
            var busy = event
            busy.message.setYaraScan(.notScanned(YaraScan.busy))
            return submit(restamped(busy, reads: \.readsYaraScan))
        }
        ticket.whenAnswered { [weak self] scan in
            self?.settle(held, with: { message in message.setYaraScan(scan) })
        }
        giveUp(on: held, after: maxWait)
    }

    /// Send everything in line and stop. Answers still to come are ignored, and an event still waiting leaves as it
    /// would if its wait ran out.
    func close() {
        state.withLockUnchecked { state in
            guard !state.isClosed else { return }
            for case .held(let held) in state.line where !held.isSettled { giveUp(held) }
            release(&state)
            state.isClosed = true
        }
    }

    /// Put an event in line as held, unless too many are held already.
    ///
    /// - Parameter held: The event.
    /// - Returns: Whether it's held. One that isn't is sent with the answer it has.
    private func enqueue(_ held: Held) -> Bool {
        state.withLockUnchecked { state -> Bool in
            guard !state.isClosed, state.held < maxHeld else { return false }
            state.held += 1
            state.line.append(.held(held))
            return true
        }
    }

    /// Give up on an event's answer after a while. Not on the answer's own queue, which a stuck read or a long scan
    /// would block.
    ///
    /// - Parameters:
    ///   - held: The event.
    ///   - wait: How long.
    private func giveUp(on held: Held, after wait: TimeInterval) {
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + wait) { [weak self] in
            guard let self else { return }
            self.state.withLockUnchecked { state in
                guard !state.isClosed, !held.isSettled else { return }
                self.giveUp(held)
                self.release(&state)
            }
        }
    }

    /// Settle an event as its wait running out does. Call under the lock.
    ///
    /// - Parameter held: The event.
    private func giveUp(_ held: Held) {
        if let givingUp = held.givingUp {
            givingUp(&held.event.message)
            held.isChanged = true
        }
        held.isSettled = true
    }

    /// Finish an event's wait and send whatever is ready. Only the first answer for an event counts.
    ///
    /// - Parameters:
    ///   - held: The event.
    ///   - change: What the answer changes, or `nil` to send it as it is.
    private func settle(_ held: Held, with change: ((inout Message) -> Void)?) {
        state.withLockUnchecked { state in
            guard !state.isClosed, !held.isSettled else { return }
            if let change {
                change(&held.event.message)
                held.isChanged = true
            }
            held.isSettled = true
            release(&state)
        }
    }

    /// Stamp an event again, with its rules and its sequence steps, when a set reads what changed. Call under the
    /// lock, as it's sent.
    ///
    /// - Parameters:
    ///   - event: The event.
    ///   - reads: Does a set read what changed?
    /// - Returns: It, as it's sent.
    private func restamped(_ event: Stamped, reads: (CompiledIndicators) -> Bool) -> Stamped {
        var event = event
        guard let indicators = event.indicators, reads(indicators) else { return event }
        event.steps = indicators.stamp(&event.message, values: &values, chains: event.chains, deferringSteps: true)
        return event
    }

    /// When the line has grown past ``maxLine``, give up on the oldest events still held, until it's sent down to
    /// it. Call under the lock, after adding to the line.
    ///
    /// - Parameter state: The line.
    private func trim(_ state: inout State) {
        while state.line.count > maxLine {
            guard let oldest = state.line.lazy.compactMap({ slot -> Held? in
                if case .held(let held) = slot, !held.isSettled { return held }
                return nil
            }).first else { return }
            giveUp(oldest)
            release(&state)
        }
    }

    /// Send from the front of the line up to the first event still held. Call under the lock.
    ///
    /// The sent slots are removed together at the end, so a long line isn't shifted once per slot.
    ///
    /// - Parameter state: The line.
    private func release(_ state: inout State) {
        var sent = 0
        walk: while sent < state.line.count {
            switch state.line[sent] {
            case .ready(let event):
                emit(event)
            case .stamped(let event):
                send(event)
            case .held(let held):
                guard held.isSettled else { break walk }
                state.held -= 1
                send(held.isChanged ? restamped(held.event, reads: held.reads) : held.event)
            }
            sent += 1
        }
        state.line.removeFirst(sent)
    }

    /// Send a stamped event now, or queue it behind any held events.
    ///
    /// - Parameter event: The event.
    private func submit(_ event: Stamped) {
        state.withLockUnchecked { state in
            guard !state.isClosed else { return }
            if state.line.isEmpty { return send(event) }
            state.line.append(.stamped(event))
            trim(&state)
        }
    }

    /// Advance a stamped event's sequences, then encode and emit it. Call under the lock, in the line's order.
    ///
    /// - Parameter event: The event.
    private func send(_ event: Stamped) {
        var message = event.message
        event.indicators?.advance(&message, steps: event.steps, values: &values, chains: event.chains)
        guard let json = try? encoder.encode(message) else {
            return Self.logger.fault("Couldn't encode an event a lane held, so it was dropped.")
        }
        emit(CapturedEvent(json: json, eventClass: eventClass))
    }
}
