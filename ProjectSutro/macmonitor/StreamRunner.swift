//
//  StreamRunner.swift
//  macmonitor
//
//  Created by Brandon Dalton on 10/5/26.
//

import Foundation
import SutroESFramework


// MARK: - Stream runner
/// `macmonitor stream`, as a process: standard output and error, signals, and the exit status. The stream itself
/// is ``StreamCommand``'s.
///
/// **Stopping:** the first `SIGINT`, `SIGTERM` or `SIGHUP` asks the Security Extension to stop, and batches keep being
/// written until it answers, then `macmonitor` exits by that signal. If the answer doesn't come within 3 seconds
/// (standard output is stalled, say), a ``StopWatchdog`` exits anyway, and so does a second signal. A stream that
/// stops itself at its `--count` or `--for` exits 0.
///
/// **Summary:** with `--summary FILE`, the file is opened before the stream starts. The summary is written just
/// before `macmonitor` exits, whichever way it exits: the stream's end, the watchdog, or a second signal.
enum StreamRunner {
    /// Start streaming to standard output, over the live connection to the Security Extension. Runs on the main
    /// queue until it exits.
    ///
    /// - Parameter invocation: The stream asked for.
    static func start(_ invocation: StreamInvocation) {
        let client = StreamClient.live()
        let isTerminal = isatty(STDOUT_FILENO) == 1
        let format = invocation.resolvedFormat(isTerminal: isTerminal)
        let formatter: StreamPipeline.Formatter
        if format == .text && !invocation.filter.readsRecords {
            formatter = .text(TextEventFormatter())
        } else {
            /// JSONL, or text with a filter that reads each event's record.
            guard let model = ExportEncoder.model else {
                CommandLineTool.fail(CommandLineFailure(.software, "Mac Monitor's event model is missing."))
            }
            /// Each record lists the indicators the Security Extension matched as it captured the event.
            let encoders = StreamPipeline.Formatter.encoders(model: model, pretty: format == .pretty)
            formatter = format == .text ? .text(TextEventFormatter(), records: encoders) : .jsonl(encoders)
        }
        let pipeline = StreamPipeline(formatter: formatter, scope: .current(includeSelf: invocation.includeSelf),
                                      forTerminal: isTerminal, filter: invocation.filter, limit: invocation.limit)
        let summaryFile = invocation.summaryPath.map(openSummary)
        let command = StreamCommand(client: client, pipeline: pipeline, output: FileOutput(descriptor: STDOUT_FILENO),
                                    toolVersion: ToolVersion.current, isChatty: isatty(STDERR_FILENO) == 1,
                                    diagnose: FileOutput.writeError)
        /// Before an exit that doesn't wait for the stream's end, write what the stream did so far.
        let forcedExit: @Sendable (Int32) -> Void = { number in
            summaryFile?.write(command.summary(for: nil, signal: number))
        }
        /// Exits when a stop takes longer than its deadline.
        let watchdog = StopWatchdog { status in
            forcedExit(status - 128)
            _exit(status)
        }
        let trap = SignalTrap.start(stop: { number in
            command.stop()
            watchdog.arm(for: number)
        }, beforeForcedExit: forcedExit)
        /// 0 for a stream that stopped itself or lost its reader, else the failure's status.
        command.run(invocation) { outcome in
            DispatchQueue.main.async {
                if let summaryFile {
                    let exiting = outcome.exiting(arguments: CommandLineTool.arguments, isRoot: geteuid() == 0)
                    write(command.summary(for: exiting, signal: trap.stoppingSignal.withLock { $0 }), to: summaryFile)
                }
                if case .failed(let failure) = outcome { trap.finish(failure) }
                trap.finish()
            }
        }
    }

    /// Open the summary's file, or exit 73 when it can't be.
    ///
    /// - Parameter path: The `--summary` path.
    /// - Returns: The open file.
    private static func openSummary(_ path: String) -> StreamSummaryFile {
        let owner = StreamSummaryFile.sudoOwner(in: ProcessInfo.processInfo.environment)
        do {
            return try StreamSummaryFile(path: path, owner: owner)
        } catch let failure as CommandLineFailure {
            CommandLineTool.fail(failure)
        } catch {
            CommandLineTool.fail(CommandLineFailure(.cantCreate, "The summary file can't be written."))
        }
    }

    /// Write the summary, and say so on standard error when that fails. The exit status stays the stream's.
    ///
    /// - Parameters:
    ///   - summary: The summary.
    ///   - file: Its file.
    private static func write(_ summary: StreamEndSummary, to file: StreamSummaryFile) {
        guard let code = file.write(summary) else { return }
        FileOutput.writeError("macmonitor: the summary couldn't be written to \(TerminalSafeText.text(file.path)): "
                              + "\(String(cString: strerror(code))).")
    }
}
