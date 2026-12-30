//
//  StreamCommand.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 10/5/26.
//

import Foundation
import os


// MARK: - Stream command
/// `macmonitor stream` (command line context): start the stream, write each batch, report drops, stop.
///
/// Each batch is written on one serial queue, then replied to: the reply is the stream's back-pressure, so a slow
/// reader slows the Security Extension's batches for this stream only, and past its buffer the stream pauses. A stop
/// is answered only once every batch before it has been replied to, so by the time the answer is handled here every
/// event captured before the stop has been written. A stream stops itself the same way once it has written its
/// `--count` of events or run for its `--for` time.
///
/// Diagnostics go to standard error: a drop notice at most once a second, a version mismatch, field filters the
/// Security Extension can't apply, each change to the saved mute set the stream follows, and (when standard error is
/// a terminal) a banner and a summary. Gaps a field filter leaves are never reported as losses.
public final class StreamCommand: NSObject {
    /// How a stream ended.
    public enum Outcome: Equatable {
        /// A stop was answered, with what the stream delivered and lost (`nil` if the answer had none).
        case stopped(StreamSummary?)
        /// The reader closed standard output (`| head`): a success.
        case outputClosed
        /// The stream couldn't start or went away.
        case failed(CommandLineFailure)
    }
    
    /// The shortest time between two drop notices, in nanoseconds.
    static let noticeInterval: UInt64 = 1_000_000_000
    let client: StreamClient
    private let pipeline: StreamPipeline
    private let output: StreamOutput
    /// Writes one line to standard error.
    private let diagnose: (String) -> Void
    /// Banner and summary: only when standard error is a terminal.
    private let isChatty: Bool
    /// `macmonitor`'s own version, such as "3.0.0 (1)".
    private let toolVersion: String
    /// How long to wait for the list `--indicator` is checked against (``checkIndicators(_:timeout:completion:)``).
    private let indicatorTimeout: DispatchTimeInterval
    /// How long to wait for the start request's answer.
    private let startTimeout: DispatchTimeInterval
    /// How long a stop from outside the stream, such as a signal's, waits for the Security Extension's answer.
    private let stopTimeout: DispatchTimeInterval
    /// Writes batches and handles answers, in order.
    private let queue = DispatchQueue(label: "com.swiftlydetecting.agent.cli.stream")
    /// Called once, on ``queue``, with how the stream ended.
    var completion: ((Outcome) -> Void)?
    /// When the last drop notice was written (uptime nanoseconds).
    private var lastNotice: UInt64 = 0
    /// How long the stream runs before it stops itself, if it does.
    private var duration: TimeInterval?
    /// Has a stop been asked for? Only the first is sent.
    private var isStopping = false
    /// Has the first `--predicate` that couldn't be evaluated been reported?
    private var saidUnchecked = false
    /// The field filters the stream asked for.
    private var askedFieldFilters: Set<FieldFilter> = []
    /// The batches that came before the answer, for a stream of a process tree, each with its reply, until the answer
    /// is handled (`StreamCommand+Tree.swift`). `nil` writes each batch as it comes.
    var heldBatches: [(events: [Data], reply: () -> Void)]?
    /// What the stream's summary says, kept up to date on ``queue`` and read from any thread.
    private let progress = OSAllocatedUnfairLock(initialState: Progress())

    /// What the stream's summary says so far (``StreamEndSummary``).
    struct Progress: Sendable {
        /// What the pipeline did with the events.
        var counts = StreamPipeline.Counts()
        /// The Security Extension's version, once it answered.
        var sensorVersion: String?
        /// When the Security Extension started the stream.
        var startedAt: Date?
        /// What asked the stream to stop, once something did.
        var stopReason: StreamEndSummary.Ending?
        /// Did the stop's own request go unanswered in its timeout?
        var stopTimedOut = false
        /// The Security Extension's answer to the stop.
        var sensorSummary: StreamSummary?
    }
    
    /// - Parameters:
    ///   - client: The connection to the Security Extension, not yet activated.
    ///   - pipeline: Turns batches into output.
    ///   - output: Where events are written.
    ///   - toolVersion: `macmonitor`'s own version.
    ///   - isChatty: Write the banner and the summary (standard error is a terminal).
    ///   - diagnose: Writes one line to standard error.
    ///   - indicatorTimeout: How long to wait for the Mac's indicators, for `--indicator`: 10 seconds unless given.
    ///   - startTimeout: How long to wait for the start request's answer: 10 seconds unless given.
    ///   - stopTimeout: How long ``stop()`` waits for the Security Extension's answer: 2 seconds unless given.
    public init(client: StreamClient, pipeline: StreamPipeline, output: StreamOutput, toolVersion: String,
                isChatty: Bool, diagnose: @escaping (String) -> Void,
                indicatorTimeout: DispatchTimeInterval = .seconds(10),
                startTimeout: DispatchTimeInterval = .seconds(10),
                stopTimeout: DispatchTimeInterval = .seconds(2)) {
        self.client = client
        self.indicatorTimeout = indicatorTimeout
        self.startTimeout = startTimeout
        self.stopTimeout = stopTimeout
        self.pipeline = pipeline
        self.output = output
        self.toolVersion = toolVersion
        self.isChatty = isChatty
        self.diagnose = diagnose
    }
    
    /// Start streaming. With `--indicator`, each is checked against the Mac's indicators first, and the stream doesn't
    /// start if one can't match (`StreamCommand+Indicators.swift`).
    ///
    /// - Parameters:
    ///   - invocation: The stream asked for.
    ///   - completion: Called once, on the command's queue, with how the stream ended.
    public func run(_ invocation: StreamInvocation, completion: @escaping (Outcome) -> Void) {
        queue.sync {
            self.completion = completion
            duration = invocation.duration
            askedFieldFilters = invocation.fieldFilters
            /// Until the answer says which apply: a batch can arrive before it's handled.
            pipeline.meter.fieldFilteredTypes = Set(invocation.fieldFilters.map { Int($0.event.rawValue) })
            /// A tree stream holds batches until the answer, and counts no gaps (`StreamCommand+Tree.swift`).
            if invocation.tree != nil {
                heldBatches = []
                pipeline.meter.countsGaps = false
            }
        }
        client.activate(receiving: self) { [weak self] failure in
            self?.queue.async { self?.end(.failed(failure)) }
        }
        guard !invocation.filter.indicators.isEmpty else { return start(invocation.options) }
        checkIndicators(invocation.filter.indicators, timeout: indicatorTimeout) { [self] failure in
            guard let failure else { return start(invocation.options) }
            queue.async { [self] in end(.failed(failure)) }
        }
    }

    /// Ask the Security Extension to start the stream. One older than `macmonitor` refuses the network flows it
    /// doesn't know, so a stream that names them beside other events is asked for once more without them
    /// (``withoutFlows(_:refusedBy:toolVersion:)``). An answer handled after the stream has ended is ignored: a stop
    /// can be answered first.
    ///
    /// - Parameters:
    ///   - options: The stream asked for.
    ///   - leftOutFlows: Were the flows left out for an older Security Extension?
    private func start(_ options: StreamOptions, leftOutFlows: Bool = false) {
        client.send(StreamRequest(.stream, options: options), timeout: startTimeout) { [self] result in
            queue.async { [self] in
                guard completion != nil else { return }
                switch result {
                case .failure(let failure):
                    end(.failed(failure))
                case .success(let reply):
                    if let others = Self.withoutFlows(options, refusedBy: reply, toolVersion: toolVersion) {
                        return start(others, leftOutFlows: true)
                    }
                    if let failure = CommandLineFailure.reply(reply) ?? treeFailure(reply) {
                        return end(.failed(failure))
                    }
                    started(reply, leftOutFlows: leftOutFlows)
                    writeHeldBatches()
                }
            }
        }
    }
    
    /// Stop: no new events, write every event already captured, then end with the summary. Once a stop has been asked
    /// for, or the stream has ended, this does nothing.
    ///
    /// A signal's stop waits the stop timeout, 2 seconds unless the command was made with another, and the tool's
    /// watchdog backs it up. The stream's own stops at its `--count` or `--for` wait as long as it takes. The answer
    /// comes only after every queued batch is written, which takes a while under a slow reader.
    public func stop() {
        stop(.signal, timeout: stopTimeout)
    }
    
    /// Ask the Security Extension to stop the stream, once.
    ///
    /// - Parameters:
    ///   - reason: What asked for the stop, for the summary.
    ///   - timeout: How long to wait for the Security Extension's answer, or `nil` to wait as long as it takes.
    private func stop(_ reason: StreamEndSummary.Ending, timeout: DispatchTimeInterval?) {
        queue.async { [self] in
            guard completion != nil, !isStopping else { return }
            isStopping = true
            answerHeldBatches()
            progress.withLock { $0.stopReason = reason }
            client.send(StreamRequest(.stop), timeout: timeout) { [self] result in
                queue.async { [self] in
                    switch result {
                    case .success(let reply): end(.stopped(reply.summary))
                    case .failure(let failure):
                        if failure == .noAnswer { progress.withLock { $0.stopTimedOut = true } }
                        end(.failed(failure))
                    }
                }
            }
        }
    }
}


// MARK: - Receiving
extension StreamCommand: StreamReaderProtocol {
    /// Write a batch, then reply. Once the stream has ended, reply right away and write nothing. A stream of a process
    /// tree holds a batch that comes before the answer, and replies only once it's written, a stop is asked for or
    /// the stream ends, so the Security Extension sends no more than its window of batches meanwhile.
    ///
    /// - Parameters:
    ///   - events: Wire events, oldest first.
    ///   - reply: Lets the Security Extension send the next batch.
    public func receive(events: [Data], reply: @escaping () -> Void) {
        queue.async { [self] in
            guard completion != nil else { return reply() }
            guard heldBatches == nil else {
                heldBatches?.append((events, reply))
                if isStopping { answerHeldBatches() }
                return
            }
            write(events)
            reply()
        }
    }
    
    /// Write a batch, say what it lost, and stop at `--count`. Call on ``queue``.
    ///
    /// - Parameter events: Wire events, oldest first.
    func write(_ events: [Data]) {
        do {
            try output.write(pipeline.process(events))
        } catch StreamOutputError.closed {
            return end(.outputClosed)
        } catch StreamOutputError.failed(let code) {
            return end(.failed(.output(code)))
        } catch {
            return end(.failed(.output(EIO)))
        }
        noticeDrops()
        if let reason = pipeline.uncheckedReason, !saidUnchecked {
            saidUnchecked = true
            diagnose("macmonitor: \(reason)")
        }
        progress.withLock { $0.counts = pipeline.counts }
        if pipeline.isFull { stop(.count, timeout: nil) }
    }
    
    /// Say that the saved mute set changed, terminal or not: the stream stops showing what it now mutes, and muted
    /// events never show as lost.
    ///
    /// - Parameter change: A JSON encoded ``MuteSetChange``.
    public func savedMutesChanged(_ change: Data) {
        queue.async { [self] in
            guard completion != nil else { return }
            diagnose("macmonitor: \(Self.describe(MuteSetChange.decode(change)))")
        }
    }
}


// MARK: - Diagnostics
extension StreamCommand {
    /// The stream started: say so, and warn if the Security Extension is another version, can't apply the field
    /// filters asked for, or can't stream network flows. Call on ``queue``.
    ///
    /// - Parameters:
    ///   - reply: The stream request's answer.
    ///   - leftOutFlows: Were the flows left out for an older Security Extension?
    private func started(_ reply: StreamReply, leftOutFlows: Bool) {
        if let duration {
            queue.asyncAfter(deadline: .now() + duration) { [weak self] in self?.stop(.duration, timeout: nil) }
        }
        progress.withLock { progress in
            progress.sensorVersion = reply.sensorVersion
            progress.startedAt = Date()
        }
        if reply.sensorVersion != toolVersion {
            diagnose("""
                macmonitor: macmonitor is \(toolVersion) but the Security Extension is \(reply.sensorVersion). Open \
                Mac Monitor to finish updating.
                """)
        }
        Self.flowWarning(reply.stream, leftOut: leftOutFlows).map(diagnose)
        let echoed = reply.stream?.fieldFilters
        pipeline.meter.fieldFilteredTypes = Self.fieldFilteredTypes(echoed: echoed)
        if echoed == nil, let stream = reply.stream {
            Self.unappliedFieldFilters(asked: askedFieldFilters, events: stream.events).forEach(diagnose)
        }
        /// A Security Extension that echoes its filters has indicators to list. The answer can come at any time,
        /// and no answer says nothing.
        if let echoed, !echoed.isEmpty {
            client.send(IndicatorRequest(.list), timeout: indicatorTimeout) { [weak self] result in
                guard let self, case .success(let listed) = result else { return }
                Self.starvedIndicators(echoed: echoed, indicators: IndicatorSet(listed)).forEach(self.diagnose)
            }
        }
        guard isChatty, let stream = reply.stream else { return }
        /// Say how to see what the saved set hides: a stream applies it unless asked not to.
        let mutes = stream.savedMutes.map { "with \($0) saved mutes (--no-mutes shows everything)" }
            ?? "without the saved mutes"
        let events = String.counted(stream.events.count, "event")
        let tree = stream.tree.map(Self.describe) ?? ""
        diagnose("macmonitor: streaming \(events)\(tree) \(mutes)\(Self.keeping(echoed: echoed)). \(ending)")
    }
    
    /// How the stream ends, for the banner.
    ///
    /// - Returns: "Press Ctrl-C to stop.", or such as "Stops after 100 events or 5 minutes, or press Ctrl-C."
    private var ending: String {
        let limits = [pipeline.limit.map { String.counted($0, "event") }, duration.map(Self.describe)].compactMap { $0 }
        guard !limits.isEmpty else { return "Press Ctrl-C to stop." }
        return "Stops after \(limits.joined(separator: " or ")), or press Ctrl-C."
    }
    
    /// Write a notice for events lost since the last one, at most once every ``noticeInterval``. Call on ``queue``.
    ///
    /// - Parameter now: The uptime in nanoseconds.
    private func noticeDrops(now: UInt64 = DispatchTime.now().uptimeNanoseconds) {
        guard now &- lastNotice >= Self.noticeInterval else { return }
        let reports = pipeline.meter.takeReport()
        guard !reports.isEmpty else { return }
        lastNotice = now
        diagnose("macmonitor: \(Self.lost(reports))")
    }
    
    /// End the stream once: write the summary when there is one and it's wanted, complete, and close the connection.
    /// Call on ``queue``.
    ///
    /// - Parameter outcome: How the stream ended.
    private func end(_ outcome: Outcome) {
        guard let completion else { return }
        self.completion = nil
        /// Batches still held are never written.
        heldBatches?.forEach { $0.reply() }
        heldBatches?.removeAll()
        progress.withLock { progress in
            progress.counts = pipeline.counts
            if case .stopped(let summary) = outcome { progress.sensorSummary = summary }
        }
        if case .stopped(let summary?) = outcome, isChatty {
            let lost = Self.losses(seen: pipeline.meter.dropped, summary: summary)
            let written = Self.writtenDetail(filtered: pipeline.filtered, outsideTree: summary.outsideTree)
            diagnose("""
                macmonitor: wrote \(pipeline.written) events\(written)\(Self.leftOut(summary.fieldFiltered)), \
                lost \(lost.total) \
                (\(lost.byEndpointSecurity) by Endpoint Security, \(lost.total - lost.byEndpointSecurity) while \
                macmonitor was behind)\(Self.flowLosses(summary)).
                """)
        }
        if pipeline.unchecked > 0 {
            diagnose("macmonitor: --predicate couldn't be checked on \(String.counted(pipeline.unchecked, "event")).")
        }
        if pipeline.unreadable > 0 {
            diagnose("macmonitor: \(pipeline.unreadable) events couldn't be read.")
        }
        completion(outcome)
        /// The Security Extension closes the stream, if it hasn't already.
        client.invalidate()
    }
}


// MARK: - Summary
extension StreamCommand.Outcome {
    /// The outcome as `macmonitor` exits with it, so its summary agrees: a failure that `sudo` would help says so.
    ///
    /// - Parameters:
    ///   - arguments: The whole command line, without the program's name.
    ///   - isRoot: Is `macmonitor` running as root?
    /// - Returns: The outcome, with its failure as ``CommandLineFailure/suggestingSudo(arguments:isRoot:)`` gives it.
    public func exiting(arguments: [String], isRoot: Bool) -> Self {
        guard case .failed(let failure) = self else { return self }
        return .failed(failure.suggestingSudo(arguments: arguments, isRoot: isRoot))
    }
}

extension StreamCommand {
    /// The stream's summary for `--summary`, from any thread: how it ended, whether its drain completed, and what it
    /// wrote and lost so far.
    ///
    /// - Parameters:
    ///   - outcome: How the stream ended, or `nil` when `macmonitor` exits before it does: the watchdog's exit, or a
    ///     second signal's.
    ///   - signal: The signal that stopped the stream, if one did.
    ///   - date: When it ended: now unless given.
    /// - Returns: The summary.
    public func summary(for outcome: Outcome?, signal: Int32?, at date: Date = Date()) -> StreamEndSummary {
        let progress = progress.withLock { $0 }
        // A started stream whose signal's stop a slow drain kept from its answer still ended by the signal.
        let drainOutlastedSignal = progress.stopReason == .signal && progress.stopTimedOut && progress.startedAt != nil
        let ending: StreamEndSummary.Ending, failure: String?
        switch outcome {
        case .stopped: (ending, failure) = (progress.stopReason ?? .signal, nil)
        case .outputClosed: (ending, failure) = (.outputClosed, nil)
        case .failed(.noAnswer) where drainOutlastedSignal: (ending, failure) = (.signal, nil)
        case .failed(let reason): (ending, failure) = (.failed, reason.message)
        case nil: (ending, failure) = (.signal, nil)
        }
        let drained = if case .stopped = outcome { true } else { false }
        return StreamEndSummary(ending: ending, signal: signal, drainCompleted: drained,
                                exitStatus: StreamEndSummary.exitStatus(for: outcome, signal: signal),
                                failure: failure, toolVersion: toolVersion, sensorVersion: progress.sensorVersion,
                                startedAt: progress.startedAt, endedAt: date, counts: progress.counts,
                                sensorSummary: progress.sensorSummary)
    }
}
