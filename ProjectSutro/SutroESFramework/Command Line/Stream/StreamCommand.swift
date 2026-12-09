//
//  StreamCommand.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 10/5/26.
//

import Foundation
import os


// MARK: - Output
/// Where `macmonitor` writes events: standard output in the tool, a buffer in the tests.
public protocol StreamOutput: AnyObject {
    /// Write all of `data`, however long that takes.
    ///
    /// - Parameter data: The bytes.
    /// - Throws: ``StreamOutputError``.
    func write(_ data: Data) throws
}


extension StreamOutput {
    /// Write all of `data` for a command that writes its answer and exits: a closed pipe (`| head`) is a success.
    ///
    /// - Parameter data: The bytes.
    /// - Returns: Success, or ``CommandLineFailure/output(_:)`` for any other write error: exit 74.
    public func writeResult(_ data: Data) -> Result<Void, CommandLineFailure> {
        do {
            try write(data)
        } catch StreamOutputError.closed {
            /// The reader has what it wanted.
        } catch StreamOutputError.failed(let code) {
            return .failure(.output(code))
        } catch {
            return .failure(.output(EIO))
        }
        return .success(())
    }
}


/// Why output couldn't be written.
public enum StreamOutputError: Error, Equatable {
    /// The reader went away (`EPIPE`), as `| head` does once it has its lines: not a failure.
    case closed
    /// Another write error, by `errno`.
    case failed(Int32)
}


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
    /// How long a stop from outside the stream, such as a signal's, waits for the Security Extension's answer.
    private let stopTimeout: DispatchTimeInterval
    /// Writes batches and handles answers, in order.
    private let queue = DispatchQueue(label: "com.swiftlydetecting.agent.cli.stream")
    /// Called once, on ``queue``, with how the stream ended.
    private var completion: ((Outcome) -> Void)?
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
    ///   - stopTimeout: How long ``stop()`` waits for the Security Extension's answer: 2 seconds unless given.
    public init(client: StreamClient, pipeline: StreamPipeline, output: StreamOutput, toolVersion: String,
                isChatty: Bool, diagnose: @escaping (String) -> Void,
                indicatorTimeout: DispatchTimeInterval = .seconds(10),
                stopTimeout: DispatchTimeInterval = .seconds(2)) {
        self.client = client
        self.indicatorTimeout = indicatorTimeout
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
    /// (``withoutFlows(_:refusedBy:toolVersion:)``).
    ///
    /// - Parameters:
    ///   - options: The stream asked for.
    ///   - leftOutFlows: Were the flows left out for an older Security Extension?
    private func start(_ options: StreamOptions, leftOutFlows: Bool = false) {
        client.send(StreamRequest(.stream, options: options), timeout: .seconds(10)) { [self] result in
            queue.async { [self] in
                switch result {
                case .failure(let failure):
                    end(.failed(failure))
                case .success(let reply):
                    if let others = Self.withoutFlows(options, refusedBy: reply, toolVersion: toolVersion) {
                        return start(others, leftOutFlows: true)
                    }
                    if let failure = CommandLineFailure.reply(reply) { return end(.failed(failure)) }
                    started(reply, leftOutFlows: leftOutFlows)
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
    /// Write a batch, then reply. Once the stream has ended, reply right away and write nothing.
    ///
    /// - Parameters:
    ///   - events: Wire events, oldest first.
    ///   - reply: Lets the Security Extension send the next batch.
    public func receive(events: [Data], reply: @escaping () -> Void) {
        queue.async { [self] in
            defer { reply() }
            guard completion != nil else { return }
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
                Self.starvedIndicators(echoed: echoed, indicators: listed.indicators).forEach(self.diagnose)
            }
        }
        guard isChatty, let stream = reply.stream else { return }
        /// Say how to see what the saved set hides: a stream applies it unless asked not to.
        let mutes = stream.savedMutes.map { "with \($0) saved mutes (--no-mutes shows everything)" }
            ?? "without the saved mutes"
        let events = String.counted(stream.events.count, "event")
        diagnose("macmonitor: streaming \(events) \(mutes)\(Self.keeping(echoed: echoed)). \(ending)")
    }
    
    /// How the stream ends, for the banner.
    ///
    /// - Returns: "Press Ctrl-C to stop.", or such as "Stops after 100 events or 5 minutes, or press Ctrl-C."
    private var ending: String {
        let limits = [pipeline.limit.map { String.counted($0, "event") }, duration.map(Self.describe)].compactMap { $0 }
        guard !limits.isEmpty else { return "Press Ctrl-C to stop." }
        return "Stops after \(limits.joined(separator: " or ")), or press Ctrl-C."
    }
    
    /// A time in words.
    ///
    /// - Parameter seconds: The time. It's held between 0 and a year, so any value converts.
    /// - Returns: Such as "30 seconds", "5 minutes" or "1 hour, 30 minutes".
    static func describe(_ seconds: TimeInterval) -> String {
        let held = seconds.isNaN ? 0 : min(max(seconds, 0), CommandLineParser.longestDuration)
        return Duration.milliseconds(Int64((held * 1_000).rounded()))
            .formatted(.units(allowed: [.hours, .minutes, .seconds, .milliseconds], width: .wide)
                .locale(Locale(identifier: "en_US")))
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
    
    /// Events lost, in a few words: "lost 120 events (open 100, close 20)".
    ///
    /// - Parameter reports: Drops by client.
    /// - Returns: The words.
    static func lost(_ reports: [CaptureDropReport]) -> String {
        let total = reports.reduce(0) { $0 + $1.dropped }
        let byType = reports.flatMap(\.droppedByType).reduce(into: [String: UInt64]()) { counts, entry in
            counts[entry.key, default: 0] += entry.value
        }
        let types = byType.sorted { ($1.value, $0.key) < ($0.value, $1.key) }
            .map { "\(CommandLineEvents.shortName($0.key)) \($0.value)" }
        let detail = types.isEmpty ? "" : " (\(types.joined(separator: ", ")))"
        return "lost \(String.counted(total, "event"))\(detail)"
    }
    
    /// A change to the saved mute set, in a sentence.
    ///
    /// - Parameter change: The change, or `nil` if it didn't read.
    /// - Returns: Such as "Mac Monitor (pid 501) changed the saved mute set: 1 added, 0 removed, 0 changed, 79 mutes
    ///   now. This stream applies it. --no-mutes shows everything."
    static func describe(_ change: MuteSetChange?) -> String {
        let consequence = "This stream applies it; --no-mutes shows everything."
        guard let change else { return "The saved mute set changed. \(consequence)" }
        return """
            \(TerminalSafeText.text(change.caller)) changed the saved mute set: \(change.added) added, \
            \(change.removed) removed, \(change.changed) changed, \(String.counted(change.mutes, "mute")) now. \
            \(consequence)
            """
    }
    
    /// What a stream lost, for its closing line.
    ///
    /// `macmonitor` sees most losses as gaps in `global_seq_num`. A loss at the very end of a stream leaves no gap,
    /// since no later event follows it, so the Security Extension's own count is used when it's larger.
    ///
    /// - Parameters:
    ///   - seen: The losses `macmonitor` saw as gaps.
    ///   - summary: The Security Extension's summary.
    /// - Returns: Every loss, and how many of them Endpoint Security dropped.
    static func losses(seen: UInt64, summary: StreamSummary) -> (total: UInt64, byEndpointSecurity: UInt64) {
        let byEndpointSecurity = UInt64(summary.droppedByEndpointSecurity)
        let counted = byEndpointSecurity + UInt64(summary.droppedWhileBehind + summary.skippedWhilePaused)
        let total = max(seen, counted)
        return (total, min(total, byEndpointSecurity))
    }
    
    /// End the stream once: write the summary when there is one and it's wanted, complete, and close the connection.
    /// Call on ``queue``.
    ///
    /// - Parameter outcome: How the stream ended.
    private func end(_ outcome: Outcome) {
        guard let completion else { return }
        self.completion = nil
        progress.withLock { progress in
            progress.counts = pipeline.counts
            if case .stopped(let summary) = outcome { progress.sensorSummary = summary }
        }
        if case .stopped(let summary?) = outcome, isChatty {
            let lost = Self.losses(seen: pipeline.meter.dropped, summary: summary)
            let filtered = pipeline.filtered > 0 ? " (\(pipeline.filtered) filtered out)" : ""
            diagnose("""
                macmonitor: wrote \(pipeline.written) events\(filtered)\(Self.leftOut(summary.fieldFiltered)), \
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
