//
//  CommandLineInvocation.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 10/5/26.
//

import Foundation
import EndpointSecurity


// MARK: - Invocation
/// What a `macmonitor` command line asks for, once parsed (``CommandLineParser``).
///
/// One case for each ``CommandLineCommand``. A command added later gets its case here too, and the
/// switches below and in `CommandLineTool.run` won't build until they say which command it is and what it does.
public enum CommandLineInvocation: Equatable {
    /// Show help: for one command, or for `macmonitor` itself.
    case help(command: String?)
    /// Show the version.
    case version
    /// List the events `macmonitor` can stream.
    case events
    /// Stream events.
    case stream(StreamInvocation)
    /// Read or change the saved mute set.
    case mute(MuteInvocation)
    /// Read or change the Mac's indicator set.
    case indicators(IndicatorInvocation)
    /// Show what's installed, what it needs, and who is capturing.
    case status(StatusInvocation)
    /// Check whether a newer Mac Monitor is out.
    case update(UpdateInvocation)
    /// Write the telemetry schema.
    case schema
    /// Check a trace against the telemetry schema.
    case validate(ValidateInvocation)
    /// Write a shell completion script.
    case completion(CommandLineShell)
    
    /// Does it need root? Its command decides (``CommandLineCommand/requiresRoot``), but for `indicators test`, which
    /// never talks to the Security Extension.
    public var requiresRoot: Bool {
        if case .indicators(let indicators) = self, !indicators.needsSecurityExtension { return false }
        return id.requiresRoot
    }
    
    /// The command it came from.
    public var id: CommandLineCommand {
        switch self {
        case .help: return .help
        case .version: return .version
        case .events: return .events
        case .stream: return .stream
        case .mute: return .mute
        case .indicators: return .indicators
        case .status: return .status
        case .update: return .update
        case .schema: return .schema
        case .validate: return .validate
        case .completion: return .completion
        }
    }
    
    /// The command's name, for messages.
    public var command: String { id.rawValue }

    /// Why `macmonitor` won't run it in this process: a command that talks to the Security Extension, run
    /// set-user-ID so that its real and effective users differ. The Security Extension decides by the caller's user,
    /// so `macmonitor` only runs such a command as the user who started it.
    ///
    /// - Parameters:
    ///   - realUser: The process's real user, as `getuid()` gives it.
    ///   - effectiveUser: Its effective user, as `geteuid()` gives it.
    /// - Returns: ``CommandLineFailure/setUserID(_:)`` (exit 77), or `nil` to run it.
    public func refusal(realUser: uid_t, effectiveUser: uid_t) -> CommandLineFailure? {
        requiresRoot && realUser != effectiveUser ? .setUserID(command) : nil
    }
}


// MARK: - Stream
/// `macmonitor stream [EVENT...] [--format text|jsonl|pretty] [--json] [--pretty] [--text] [--no-mutes]
/// [--include-self] [--yara-scan] [--no-url-paths] [--every EVENT] [--for DURATION] [--count N] [--summary FILE]
/// [--tree PID] [--tree-process NAME|PATH] [--fork-tree] [FILTER...]`.
public struct StreamInvocation: Equatable {
    /// The events, each once, in the order named. None means Mac Monitor's defaults.
    public var events: [es_event_type_t] = []
    /// The output format, or `nil` to choose by whether standard output is a terminal.
    public var format: StreamOutputFormat?
    /// Apply the saved mute set? `--no-mutes` turns it off.
    public var appliesSavedMutes: Bool = true
    /// Show the pipeline's own events? `--include-self`.
    public var includeSelf: Bool = false
    /// Scan written files and the scripts execs run with Apple's XProtect rules? `--yara-scan`.
    public var scansWrittenFiles: Bool = false
    /// Keep the paths of the flows' URLs? `--no-url-paths` turns it off.
    public var recordsURLPaths: Bool = true
    /// The field filters to ask for: Mac Monitor's defaults. `--every EVENT` turns off EVENT's. `--every all` turns
    /// off every one.
    public var fieldFilters: Set<FieldFilter> = Set(defaultFieldFilters)
    /// Stop after this many seconds. `--for`.
    public var duration: TimeInterval?
    /// Stop after writing this many events. `--count`.
    public var limit: Int?
    /// Where to write the stream's summary as it ends. `--summary`.
    public var summaryPath: String?
    /// Which events are written: `--pid`, `--process`, `--signing-id`, `--target`, `--grep`, `--predicate` and
    /// `--indicator`.
    public var filter = StreamFilter()
    /// The process trees to follow: `--tree`, `--tree-process` and `--fork-tree`. `nil` streams every process.
    public var tree: StreamTree?
    
    /// The request's options for the Security Extension. The field filters are always sent, even none, so a
    /// Security Extension 3.1.0 or later never reads it as a 3.0.0 request.
    public var options: StreamOptions {
        StreamOptions(events: events.map { eventTypeToString(from: $0) }, appliesSavedMutes: appliesSavedMutes,
                      fieldFilters: fieldFilters.map(\.rawValue).sorted(), scansWrittenFiles: scansWrittenFiles,
                      recordsURLPaths: recordsURLPaths, tree: tree)
    }
    
    /// The format to write in.
    ///
    /// - Parameter isTerminal: Is standard output a terminal?
    /// - Returns: The format asked for, else text on a terminal and JSONL anywhere else.
    public func resolvedFormat(isTerminal: Bool) -> StreamOutputFormat {
        format ?? (isTerminal ? .text : .jsonl)
    }
}


// MARK: - Validate
/// `macmonitor validate [--eslogger] TRACE`.
public struct ValidateInvocation: Equatable {
    /// The trace, as typed. `-` is kept, for ``ValidateCommand`` to refuse: a trace is read from a file.
    public var path: String
    /// Which keys are checked: every key, or with `--eslogger` only eslogger's.
    public var mode: TelemetryValidator.Mode = .macMonitor
}


// MARK: - Usage errors
/// A command line `macmonitor` can't act on: exit 64 (`EX_USAGE`) for one it can't read, such as an unknown option or
/// a missing argument, or 65 (`EX_DATAERR`) for one that names a mute or an indicator that can't be used, such as a
/// relative path or a predicate the Security Extension can't run.
public struct CommandLineUsageError: Error, Equatable, CustomStringConvertible {
    /// What's wrong, as a sentence.
    public let message: String
    /// The command it's about, if any, for the hint to its help.
    public let command: String?
    /// Where to read more instead of the command's help, such as "Run 'macmonitor events' to list them."
    public let hint: String?
    /// How `macmonitor` exits: ``CommandLineExit/usage``, or ``CommandLineExit/dataError`` for a mute or an
    /// indicator that can't be used.
    public let exit: CommandLineExit
    
    /// - Parameters:
    ///   - message: What's wrong.
    ///   - command: The command it's about.
    ///   - hint: Where to read more, if not the command's help.
    ///   - exit: How `macmonitor` exits: 64 unless given.
    public init(_ message: String, command: String? = nil, hint: String? = nil, exit: CommandLineExit = .usage) {
        self.message = message
        self.command = command
        self.hint = hint
        self.exit = exit
    }
    
    /// A mute on the command line that can't be used, such as one with a relative path or an unknown event. It exits
    /// 65, as a mute the Security Extension refuses does.
    ///
    /// - Parameter message: What's wrong with it.
    /// - Returns: The error, pointing to `mute`'s help.
    static func unusableMute(_ message: String) -> CommandLineUsageError {
        CommandLineUsageError(message, command: "mute", exit: .dataError)
    }
    
    /// The message and where to read more, such as "Run 'macmonitor help stream'."
    ///
    /// It's escaped for a terminal here, once, so whatever was typed into it is safe to print. That includes file names
    /// a shell expanded.
    public var description: String {
        TerminalSafeText.text("\(message) \(hint ?? "Run 'macmonitor help\(command.map { " \($0)" } ?? "")'.")")
    }
}
