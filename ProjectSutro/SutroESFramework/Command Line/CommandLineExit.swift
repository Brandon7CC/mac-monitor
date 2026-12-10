//
//  CommandLineExit.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 10/5/26.
//

import Foundation


// MARK: - Exit statuses
/// `macmonitor`'s exit statuses, from `sysexits.h`. A stream or a check stopped by a signal exits by that signal
/// instead (130 for Ctrl-C), and a closed pipe (`| head`) is a success, except that `validate` keeps its verdict: 65
/// for a trace that doesn't follow the schema, piped or not.
public enum CommandLineExit: Int32, Sendable {
    /// Done, or, for every command but `validate`, the reader closed the pipe. For `validate`, the trace has records
    /// and every one follows the schema.
    case success = 0
    /// The answer to "Continue?" was no, so nothing changed.
    case declined = 1
    /// A command line `macmonitor` can't act on: an unknown command or option, a missing argument, or a change that
    /// asks first with no terminal to ask at (`EX_USAGE`).
    case usage = 64
    /// Data `macmonitor` can't use: mutes or indicators named on the command line (a relative path, an unknown type or
    /// event, an indicator no one has or a predicate the Security Extension can't run), in a file to import, or
    /// refused by the Security Extension, or a trace to validate with a record that doesn't follow the telemetry schema
    /// or isn't JSON, or with no records (`EX_DATAERR`).
    case dataError = 65
    /// A file to import, or a trace to validate, that can't be read: missing, unreadable, or not a regular file
    /// (`EX_NOINPUT`).
    case noInput = 66
    /// The Security Extension isn't running, refused `macmonitor`, is out of date, or lacks Full Disk Access
    /// (`EX_UNAVAILABLE`).
    case unavailable = 69
    /// A bug (`EX_SOFTWARE`).
    case software = 70
    /// A stream's `--summary` file can't be created or opened for writing (`EX_CANTCREAT`).
    case cantCreate = 73
    /// Standard output, the saved mute set, or the indicators, can't be written (`EX_IOERR`).
    case ioError = 74
    /// Too many streams, or Endpoint Security clients: try again later (`EX_TEMPFAIL`).
    case temporaryFailure = 75
    /// Not root, and the Security Extension doesn't let this user without it, or run set-user-ID (`EX_NOPERM`).
    case noPermission = 77
}


// MARK: - Failures
/// Why `macmonitor` stops, with what to tell the user and how to exit.
public struct CommandLineFailure: Error, Equatable, CustomStringConvertible {
    /// The exit status.
    public let exit: CommandLineExit
    /// What to tell the user, as a sentence or two.
    public let message: String
    /// Does the message already say to use `sudo`, so ``suggestingSudo(arguments:isRoot:)`` adds no hint?
    private let advisesSudo: Bool
    
    /// The NSXPC error codes `macmonitor` can tell apart (`NSCocoaErrorDomain`).
    enum XPCError: Int {
        /// The connection was interrupted: refused before any reply, or the Security Extension exited after.
        case interrupted = 4097
        /// The connection is invalid: no such service, or it went away.
        case invalid = 4099
        /// The Security Extension didn't satisfy `macmonitor`'s code signing requirement.
        case codeSigningRequirementFailed = 4102
    }
    
    /// - Parameters:
    ///   - exit: The exit status.
    ///   - message: What to tell the user.
    public init(_ exit: CommandLineExit, _ message: String) {
        self.init(exit, message, advisesSudo: false)
    }
    
    /// - Parameters:
    ///   - exit: The exit status.
    ///   - message: What to tell the user.
    ///   - advisesSudo: Does the message already say to use `sudo`?
    private init(_ exit: CommandLineExit, _ message: String, advisesSudo: Bool) {
        self.exit = exit
        self.message = message
        self.advisesSudo = advisesSudo
    }
    
    /// The message, as `macmonitor` prints it on standard error.
    public var description: String {
        "macmonitor: \(message)"
    }
    
    /// A command that talks to the Security Extension, run set-user-ID: `macmonitor` only runs as the user who
    /// started it, so the Security Extension decides by who that is.
    ///
    /// - Parameter command: The command, such as "mute".
    /// - Returns: The failure: exit 77, already saying to use `sudo`, so it gets no hint.
    public static func setUserID(_ command: String) -> CommandLineFailure {
        CommandLineFailure(.noPermission, """
            '\(command)' doesn't run set-user-ID: its real and effective users must match. Run it with sudo instead.
            """, advisesSudo: true)
    }
    
    /// The same failure, saying how to run the same command line again with `sudo` when the Security Extension
    /// refused a caller who isn't root (exit 77). A connection it cut off before answering (``refusedBeforeAnswer``)
    /// counts too: a Security Extension older than 3.1.0, or a `macmonitor` it doesn't trust, only accepts root's. Any
    /// other failure, or one that already says to use `sudo` (``setUserID(_:)``), is returned as it is.
    ///
    /// - Parameters:
    ///   - arguments: The whole command line, without the program's name.
    ///   - isRoot: Is `macmonitor` running as root? Then `sudo` wouldn't help.
    /// - Returns: The failure.
    public func suggestingSudo(arguments: [String], isRoot: Bool) -> CommandLineFailure {
        guard !isRoot, !advisesSudo, exit == .noPermission || self == .refusedBeforeAnswer else { return self }
        let reason = self == .refusedBeforeAnswer ? "The Security Extension refused macmonitor without root." : message
        let line = (["sudo", "macmonitor"] + arguments.map(Self.shellQuoted)).joined(separator: " ")
        return CommandLineFailure(.noPermission, "\(reason) Run it with sudo: \(TerminalSafeText.text(line))")
    }
    
    /// The failure a command line that can't be read stands for.
    ///
    /// - Parameter error: What ``CommandLineParser/parse(_:)`` threw.
    /// - Returns: The failure: 64, or 65 for a mute that can't be used (``CommandLineUsageError/exit``), with the
    ///   error's message and where to read more.
    public static func parsing(_ error: Error) -> CommandLineFailure {
        CommandLineFailure((error as? CommandLineUsageError)?.exit ?? .usage, "\(error)")
    }
    
    /// An argument as a shell reads it back: as typed when it has only characters a shell leaves alone, else in
    /// single quotes.
    ///
    /// - Parameter argument: The argument.
    /// - Returns: Such as `list`, or `'/Users/b/My App'`.
    static func shellQuoted(_ argument: String) -> String {
        let plain = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-_./=:,+@%"))
        guard argument.isEmpty || !argument.unicodeScalars.allSatisfy(plain.contains) else { return argument }
        return "'" + argument.replacingOccurrences(of: "'", with: #"'\''"#) + "'"
    }
    
    /// The failure a Security Extension's reply stands for. Its own words are escaped for a terminal.
    ///
    /// - Parameter reply: The reply.
    /// - Returns: `nil` for ``StreamReply/Status-swift.enum/ok``, else the failure.
    public static func reply(_ reply: StreamReply) -> CommandLineFailure? {
        let reason = reply.problem.map(TerminalSafeText.text)
        let problem = reason.map { " \($0)" } ?? ""
        switch reply.status {
        case .ok:
            return nil
        case .invalid:
            return CommandLineFailure(.usage, "The Security Extension refused the request.\(problem)")
        case .unsupported:
            return CommandLineFailure(.unavailable, """
                The Security Extension (\(reply.sensorVersion)) is older than macmonitor. Open Mac Monitor to finish \
                updating its Security Extension.
                """)
        case .refused:
            return CommandLineFailure(.noPermission, reason ?? "The Security Extension refused macmonitor.")
        case .alreadyStreaming:
            return CommandLineFailure(.software, "The stream had already started.\(problem)")
        case .sessionLimit, .clientLimit:
            return CommandLineFailure(.temporaryFailure, reason ?? "Too many streams are running.")
        case .notPermitted, .failed:
            return CommandLineFailure(.unavailable, reason ?? "Endpoint Security refused the stream.")
        }
    }
    
    /// The failure a Security Extension's answer to a mute request stands for.
    ///
    /// - Parameter reply: The answer.
    /// - Returns: `nil` for `ok`, else the failure, with the Security Extension's reasons escaped for a terminal, or a
    ///   sentence of its own when it gave none.
    public static func reply(_ reply: MuteReply) -> CommandLineFailure? {
        let problems = reply.problems.map(TerminalSafeText.text).joined(separator: " ")
        let failure = { (exit: CommandLineExit, fallback: String) in
            CommandLineFailure(exit, problems.isEmpty ? fallback : problems)
        }
        switch reply.status {
        case .ok: return nil
        case .refused: return failure(.noPermission, "The Security Extension refused the change.")
        case .invalid: return failure(.dataError, "The Security Extension refused the mutes: they can't be used.")
        case .storageFailed: return failure(.ioError, "The saved mute set couldn't be written, so nothing changed.")
        case .readOnly:
            return failure(.unavailable, "The saved mute set was written by a newer Mac Monitor. It can only be reset.")
        case .unsupported:
            return olderSecurityExtension
        case .unreachable:
            return failure(.temporaryFailure, "What the request needs couldn't be reached. Try again later.")
        }
    }
    
    /// The failure a Security Extension's answer to an indicator request stands for.
    ///
    /// - Parameter reply: The answer.
    /// - Returns: `nil` for `ok`, else the failure, with the Security Extension's reason escaped for a terminal, or a
    ///   sentence of its own when it gave none.
    public static func reply(_ reply: IndicatorReply) -> CommandLineFailure? {
        let failure = { (exit: CommandLineExit, fallback: String) in
            CommandLineFailure(exit, reply.failure.map(TerminalSafeText.text) ?? fallback)
        }
        switch reply.status {
        case .ok: return nil
        case .refused: return failure(.noPermission, "The Security Extension refused the change.")
        case .invalid: return failure(.dataError, "The Security Extension refused the indicators.")
        case .storageFailed: return failure(.ioError, "The indicators couldn't be saved, so nothing changed.")
        case .readOnly:
            return failure(.unavailable, "The indicators were saved by a newer Mac Monitor. They can't be changed.")
        case .unsupported: return olderSecurityExtension
        case .unreachable: return failure(.temporaryFailure, "GitHub couldn't be reached. Try again later.")
        }
    }
    
    /// The Security Extension is older than `macmonitor`: it doesn't know the request.
    public static let olderSecurityExtension = CommandLineFailure(.unavailable, """
        The Security Extension is older than macmonitor. Open Mac Monitor to finish updating its Security Extension.
        """)
    
    /// The Security Extension is too old to run what a command would send, a kind of rule
    /// (``IndicatorReply/runs(_:)``) or a collection (``IndicatorReply/runsCollections``), so it isn't sent: it would
    /// refuse it as if `macmonitor` were the old one.
    ///
    /// - Parameter release: The first release that runs it, such as ``Indicator/Rule/Kind/since``.
    /// - Returns: The failure: exit 69.
    public static func olderSecurityExtension(since release: ReleaseVersion) -> CommandLineFailure {
        CommandLineFailure(.unavailable, """
            The Security Extension is older than \(release.major).\(release.minor). Open Mac Monitor to update it.
            """)
    }

    /// The Security Extension didn't answer an indicator request: one older than 3.1 has no indicators, and cuts the
    /// connection off at the request.
    public static let indicatorsUnanswered = CommandLineFailure(.unavailable, """
        The Security Extension didn't answer about indicators: it's likely older than macmonitor, or doesn't accept \
        this macmonitor. Update the Security Extension: open Mac Monitor to finish updating it.
        """)
    
    /// The Security Extension didn't answer a change to the indicators in time: it may still have made it, such as
    /// a large import it was still compiling and saving.
    public static let indicatorChangeUnanswered = CommandLineFailure(.unavailable, """
        The Security Extension didn't answer in time, so the change may have been made. Run 'macmonitor indicators \
        list' to see this Mac's indicators.
        """)

    /// The Security Extension didn't answer a check of an indicator pack in time: it may still be asking GitHub.
    public static let packCheckUnanswered = CommandLineFailure(.temporaryFailure, """
        The Security Extension didn't answer in time. It may still be asking GitHub: run 'macmonitor indicators \
        pack status' in a moment to see what it found.
        """)

    /// The failure an indicator request ended with, saying a Security Extension that didn't answer is likely older
    /// than 3.1.
    ///
    /// A Security Extension older than 3.1 cuts the connection off at any indicator request, so a cut-off connection
    /// is always one. Only a list that times out is taken for one too. A pack check that times out was reached by a
    /// Security Extension that may still be asking GitHub, and changed nothing. A change that times out was reached
    /// by one that may be slow to compile and save it, and the change may have been made.
    ///
    /// - Parameters:
    ///   - failure: Why there's no answer.
    ///   - operation: What the request asked.
    /// - Returns: ``indicatorsUnanswered`` for a connection cut off before any answer (``refusedBeforeAnswer``), or
    ///   for no answer to a list (``noAnswer``), ``packCheckUnanswered`` for no answer to a pack check,
    ///   ``indicatorChangeUnanswered`` for no answer to a change, and any other failure as it is.
    public static func indicators(_ failure: CommandLineFailure, to operation: IndicatorRequest.Operation)
        -> CommandLineFailure {
        switch failure {
        case refusedBeforeAnswer: return indicatorsUnanswered
        case noAnswer:
            switch operation {
            case .list: return indicatorsUnanswered
            case .checkPack: return packCheckUnanswered
            default: return indicatorChangeUnanswered
            }
        default: return failure
        }
    }
    
    /// The failure an XPC error stands for.
    ///
    /// - Parameters:
    ///   - error: The error from the connection's proxy.
    ///   - started: Had the Security Extension already answered? Then the connection going away means it stopped.
    ///   - closed: Had `macmonitor` closed the connection itself?
    /// - Returns: The failure: exit 69.
    public static func connection(_ error: Error, started: Bool, closed: Bool = false) -> CommandLineFailure {
        let nsError = error as NSError
        let code = nsError.domain == NSCocoaErrorDomain ? XPCError(rawValue: nsError.code) : nil
        switch (code, started) {
        case (.codeSigningRequirementFailed?, _):
            return signatureMismatch
        case (_, true):
            return stopped
        case (.invalid?, false) where !closed && nsError.saysInvalidatedHere:
            return signatureMismatch
        case (.invalid?, false):
            return CommandLineFailure(.unavailable, """
                Mac Monitor's Security Extension isn't running. Open Mac Monitor and allow its Security Extension.
                """)
        case (.interrupted?, false):
            return refusedBeforeAnswer
        default:
            return CommandLineFailure(.unavailable,
                                      "Couldn't reach the Security Extension: \(error.localizedDescription)")
        }
    }
    
    /// What answered as the Security Extension isn't signed as Mac Monitor's.
    public static let signatureMismatch = CommandLineFailure(.unavailable, """
        The Security Extension's code signature didn't match. Reinstall Mac Monitor.
        """)

    /// The Security Extension cut the connection off before answering: it doesn't accept this `macmonitor`, or it's
    /// older than `macmonitor`.
    public static let refusedBeforeAnswer = CommandLineFailure(.unavailable, """
        The Security Extension refused macmonitor. If Mac Monitor was just updated, open it once to finish updating \
        its Security Extension.
        """)
    
    /// The Security Extension went away mid-stream: it was updated, turned off, or crashed.
    public static let stopped = CommandLineFailure(.unavailable, """
        The Security Extension stopped (it was updated, turned off, or exited). Run macmonitor again once Mac \
        Monitor shows it running.
        """)
    
    /// Standard output couldn't be written.
    ///
    /// - Parameter code: The write's `errno`.
    /// - Returns: The failure: exit 74.
    public static func output(_ code: Int32) -> CommandLineFailure {
        CommandLineFailure(.ioError, "Couldn't write the output: \(errnoText(code)).")
    }
    
    /// A file that can't be read.
    ///
    /// - Parameters:
    ///   - name: The file, as a message names it, such as “mutes.json” or "Standard input".
    ///   - error: Why: what opening or reading it threw.
    /// - Returns: The failure: exit 66, such as “mutes.json” couldn't be read: No such file or directory.
    public static func unreadable(_ name: String, because error: Error) -> CommandLineFailure {
        CommandLineFailure(.noInput, "\(name) couldn't be read: \(reason(error)).")
    }
    
    /// Why a file couldn't be read, in a few words.
    ///
    /// - Parameter error: What opening or reading it threw.
    /// - Returns: Such as "No such file or directory", or "it isn't a regular file" for a folder, pipe or device.
    static func reason(_ error: Error) -> String {
        if let posix = error as? POSIXError { return errnoText(posix.code.rawValue) }
        if case .notAFile? = error as? TraceImporter.Failure { return "it isn't a regular file" }
        if (error as? CocoaError)?.code == .fileReadUnsupportedScheme { return "it isn't a regular file" }
        /// Foundation's errors for a file that can't be opened wrap the `errno` that says why.
        if let underlying = (error as NSError).userInfo[NSUnderlyingErrorKey] as? NSError,
           underlying.domain == NSPOSIXErrorDomain {
            return errnoText(Int32(underlying.code))
        }
        return error.localizedDescription
    }
    
    /// Mac Monitor's telemetry schema can't be read or compiled: a bug in the build, since the framework bundles it.
    ///
    /// - Parameter error: Why, such as ``TelemetrySchemaError/missingResource``.
    /// - Returns: The failure: exit 70.
    public static func schema(_ error: Error) -> CommandLineFailure {
        CommandLineFailure(.software, error.localizedDescription)
    }
    
    /// The Security Extension didn't answer in time.
    public static let noAnswer = CommandLineFailure(.unavailable, "The Security Extension didn't answer.")
    
    /// The answer to "Continue?" was no.
    public static let declined = CommandLineFailure(.declined, "Nothing changed.")
    
    /// A change that asks first, with no terminal to ask at.
    ///
    /// - Parameters:
    ///   - command: The command, such as "mute reset".
    ///   - changed: What it changes, such as "the indicators": the saved mute set unless given.
    /// - Returns: The failure: exit 64.
    public static func unconfirmed(_ command: String, changing changed: String = "the saved mute set")
        -> CommandLineFailure {
        CommandLineFailure(.usage, """
            '\(command)' changes \(changed) Mac Monitor and every stream follow, and there's no terminal to ask at. \
            Add --yes to go ahead.
            """)
    }
}


// MARK: - Invalidated here
private extension NSError {
    /// Does NSXPC say this process invalidated the connection?
    ///
    /// NSXPC does that itself when the other side sends something that isn't a reply and fails the code signing
    /// requirement, such as a batch ahead of its answer. The error is the one a missing service gets
    /// (``CommandLineFailure/XPCError/invalid``), and only its debug description, which isn't localized, tells them
    /// apart. A description that reads another way is taken as a missing service.
    var saysInvalidatedHere: Bool {
        (userInfo[NSDebugDescriptionErrorKey] as? String)?.contains("invalidated from this process") ?? false
    }
}
