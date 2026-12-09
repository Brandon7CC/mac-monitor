//
//  CommandLineParserTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 10/5/26.
//

import XCTest
import EndpointSecurity
@testable import SutroESFramework


// MARK: - Command line
/// Pins `macmonitor`'s command line: the defaults, event names, option syntax, help anywhere, and a usage error that
/// says what's wrong for everything else.
final class CommandLineParserTests: XCTestCase {
    /// Parse a command line written as one string.
    ///
    /// - Parameter line: The arguments, separated by spaces.
    /// - Returns: The invocation.
    /// - Throws: ``CommandLineUsageError``.
    private func parse(_ line: String) throws -> CommandLineInvocation {
        try CommandLineParser.parse(line.split(separator: " ").map(String.init))
    }
    
    /// Parse a stream command line.
    ///
    /// - Parameter line: The arguments after `stream`.
    /// - Returns: The stream, or the defaults after a test failure if it isn't one.
    /// - Throws: ``CommandLineUsageError``.
    private func stream(_ line: String) throws -> StreamInvocation {
        guard case .stream(let invocation) = try parse("stream " + line) else {
            XCTFail("'stream \(line)' isn't a stream.")
            return StreamInvocation()
        }
        return invocation
    }
    
    /// The usage error a command line gets.
    ///
    /// - Parameter line: The arguments.
    /// - Returns: The error's message, or `nil` if it parses.
    private func usageError(_ line: String) -> String? {
        thrown(CommandLineUsageError.self) { try parse(line) }?.description
    }
    
    /// `stream` alone: Mac Monitor's default events, the format by terminal, the saved mutes, no pipeline events.
    func testStreamDefaults() throws {
        let invocation = try stream("")
        XCTAssertEqual(invocation, StreamInvocation())
        XCTAssertEqual(invocation.events, [])
        XCTAssertNil(invocation.format)
        XCTAssertTrue(invocation.appliesSavedMutes)
        XCTAssertFalse(invocation.includeSelf)
        XCTAssertEqual(invocation.fieldFilters, [.modifiedCloses])
        XCTAssertEqual(invocation.options, StreamOptions(fieldFilters: ["ES_EVENT_TYPE_NOTIFY_CLOSE.modified"]))
        XCTAssertEqual(invocation.resolvedFormat(isTerminal: true), .text)
        XCTAssertEqual(invocation.resolvedFormat(isTerminal: false), .jsonl)
        XCTAssertTrue(try parse("stream").requiresRoot)
    }
    
    /// Events by short name in any case or full name, each once in order. `all` is every event macmonitor can stream:
    /// the supported Endpoint Security events, then the network flows.
    func testEventNames() throws {
        XCTAssertEqual(try stream("exec FORK ES_EVENT_TYPE_NOTIFY_EXIT exec").events,
                       [ES_EVENT_TYPE_NOTIFY_EXEC, ES_EVENT_TYPE_NOTIFY_FORK, ES_EVENT_TYPE_NOTIFY_EXIT])
        XCTAssertEqual(try stream("all").events, supportedEvents + MacMonitorEvent.allCases.map(\.type))
        XCTAssertEqual(try stream("exec all new_flow").events.count,
                       supportedEvents.count + MacMonitorEvent.allCases.count)
        XCTAssertEqual(try stream("open").options.events, ["ES_EVENT_TYPE_NOTIFY_OPEN"])
    }
    
    /// `--every close` and `--every all` turn the close filter off, in either option syntax, with or without events.
    /// The request still names the filters, none, so the Security Extension never reads it as a 3.0.0 one.
    func testEvery() throws {
        for line in ["--every close", "--every=close", "--every CLOSE", "--every ES_EVENT_TYPE_NOTIFY_CLOSE",
                     "--every all", "exec close --every close"] {
            let invocation = try stream(line)
            XCTAssertEqual(invocation.fieldFilters, [], line)
            XCTAssertEqual(invocation.options.fieldFilters, [], line)
        }
        XCTAssertEqual(try stream("exec close --every all").events, [ES_EVENT_TYPE_NOTIFY_EXEC,
                                                                      ES_EVENT_TYPE_NOTIFY_CLOSE])
        XCTAssertEqual(try stream("close").options.fieldFilters, ["ES_EVENT_TYPE_NOTIFY_CLOSE.modified"])
    }
    
    /// `--every` takes an event that has a field filter, or all, and needs a value.
    func testEveryRefusals() {
        XCTAssertEqual(usageError("stream --every exec"),
                       "--every takes close or all, not 'exec'. Run 'macmonitor help stream'.")
        XCTAssertEqual(usageError("stream --every nonsense"),
                       "--every takes close or all, not 'nonsense'. Run 'macmonitor help stream'.")
        XCTAssertEqual(usageError("stream --every"), "--every needs a value. Run 'macmonitor help stream'.")
        XCTAssertEqual(CommandLineParser.everyChoices, ["close", "all"])
    }
    
    /// AUTH, unmodeled, and unknown names are refused, pointing at `macmonitor events` only.
    func testEventsThatCantBeStreamed() {
        for name in ["ES_EVENT_TYPE_AUTH_EXEC", "auth_exec", "kextload", "nonsense", "ES_EVENT_TYPE_LAST"] {
            let message = usageError("stream \(name)")
            XCTAssertEqual(message, "'\(name)' isn't an event macmonitor can stream. Run 'macmonitor events' to list "
                                    + "them.", name)
        }
    }
    
    /// Options before or after events, `--format=` and `--format `, `--` before a name starting with a dash.
    func testOptionSyntax() throws {
        var expected = StreamInvocation()
        expected.events = [ES_EVENT_TYPE_NOTIFY_EXEC]
        expected.format = .jsonl
        expected.appliesSavedMutes = false
        expected.includeSelf = true
        for line in ["exec --format jsonl --no-mutes --include-self", "--format=jsonl --include-self exec --no-mutes",
                     "--no-mutes --include-self --format jsonl -- exec"] {
            XCTAssertEqual(try stream(line), expected, line)
        }
        XCTAssertTrue(try stream("close --yara-scan").scansWrittenFiles)
        XCTAssertTrue(try stream("close --yara-scan").options.scansWrittenFiles)
        XCTAssertFalse(try stream("close").options.scansWrittenFiles)
        XCTAssertEqual(usageError("stream --yara-scan=on")?.hasPrefix("--yara-scan takes no value."), true)
        let scanHelp = CommandLineCommand.stream.help.details
        XCTAssertTrue(scanHelp.contains("each script an exec runs") && scanHelp.contains("Needs close or exec."),
                      "--yara-scan's help covers the scripts execs run")
        XCTAssertTrue(try stream("new_flow").options.recordsURLPaths)
        XCTAssertFalse(try stream("new_flow --no-url-paths").recordsURLPaths)
        XCTAssertFalse(try stream("new_flow --no-url-paths").options.recordsURLPaths)
        XCTAssertEqual(usageError("stream --no-url-paths=yes")?.hasPrefix("--no-url-paths takes no value."), true)
        XCTAssertEqual(try stream("new_flow FLOW_CLOSED").events, MacMonitorEvent.allCases.map(\.type))
        XCTAssertEqual(try stream("--format text").format, .text)
        XCTAssertEqual(try stream("--format pretty").format, .pretty)
        XCTAssertEqual(usageError("stream -- --no-mutes"),
                       "'--no-mutes' isn't an event macmonitor can stream. Run 'macmonitor events' to list them.")
    }
    
    /// `--json`, `--pretty` and `--text` set the format. Naming the same format twice is fine, but two different ones
    /// is an error.
    func testFormatShorthands() throws {
        XCTAssertEqual(try stream("exec --json").format, .jsonl)
        XCTAssertEqual(try stream("--pretty exec").format, .pretty)
        XCTAssertEqual(try stream("--text").format, .text)
        XCTAssertEqual(try stream("--json --format jsonl").format, .jsonl)
        XCTAssertEqual(usageError("stream --json --text"),
                       "Choose one output format, not both jsonl and text. Run 'macmonitor help stream'.")
        XCTAssertEqual(usageError("stream --format text --pretty"),
                       "Choose one output format, not both text and pretty. Run 'macmonitor help stream'.")
        XCTAssertEqual(usageError("stream --json=yes"), "--json takes no value. Run 'macmonitor help stream'.")
    }
    
    /// Bad option values, missing values, values on flags, and unknown options are usage errors for `stream`.
    func testBadOptions() {
        XCTAssertEqual(usageError("stream --format xml"),
                       "--format must be text, jsonl or pretty, not 'xml'. Run 'macmonitor help stream'.")
        XCTAssertEqual(usageError("stream --format"), "--format needs a value. Run 'macmonitor help stream'.")
        XCTAssertEqual(usageError("stream --format --no-mutes"),
                       "--format needs a value. Run 'macmonitor help stream'.")
        XCTAssertEqual(usageError("stream --grep -v"), "--grep needs a value. Use --grep=-v for a value that starts "
                       + "with -. Run 'macmonitor help stream'.")
        XCTAssertEqual(try stream("--grep=-v").filter.greps.map(\.source), ["-v"])
        XCTAssertEqual(usageError("stream --no-mutes=yes"), "--no-mutes takes no value. Run 'macmonitor help stream'.")
        XCTAssertEqual(usageError("stream --frobnicate 7"),
                       "Unknown option '--frobnicate' for stream. Run 'macmonitor help stream'.")
        XCTAssertEqual(usageError("stream -x"), "Unknown option '-x' for stream. Run 'macmonitor help stream'.")
    }
    
    /// `--for` takes seconds or a number with a unit, `--count` a whole number. Both must be above 0.
    func testDurationAndCount() throws {
        let times = ["90": 90, "500ms": 0.5, "30s": 30, "5m": 300, "1.5h": 5_400, "0.25s": 0.25]
        for (value, seconds) in times {
            XCTAssertEqual(try stream("--for \(value)").duration, seconds, value)
        }
        XCTAssertEqual(try stream("exec --count=100").limit, 100)
        XCTAssertNil(try stream("exec").duration)
        XCTAssertNil(try stream("exec").limit)
        for value in ["0", "-5s", "5x", "s", "ms", "nan", "inf", "1e400"] {
            XCTAssertEqual(usageError("stream --for=\(value)"), "--for must be a time such as 30s, 5m or 1h, not "
                           + "'\(value)'. Run 'macmonitor help stream'.", value)
        }
        for value in ["0", "-1", "1.5", "ten"] {
            XCTAssertEqual(usageError("stream --count=\(value)"), "--count must be a whole number above 0, not "
                           + "'\(value)'. Run 'macmonitor help stream'.", value)
        }
        XCTAssertEqual(usageError("stream --count"), "--count needs a value. Run 'macmonitor help stream'.")
    }

    /// `--summary` takes the file to write the summary to, and nothing else does.
    func testSummary() throws {
        XCTAssertEqual(try stream("exec --summary /tmp/s.json").summaryPath, "/tmp/s.json")
        XCTAssertEqual(try stream("--summary=out.json").summaryPath, "out.json")
        XCTAssertNil(try stream("exec").summaryPath)
        XCTAssertEqual(usageError("stream --summary"), "--summary needs a value. Run 'macmonitor help stream'.")
        XCTAssertEqual(usageError("stream --summary="),
                       "--summary needs a file to write. Run 'macmonitor help stream'.")
    }

    /// `--tree` and `--tree-process` may be repeated, each value once. A path is resolved when it exists, and
    /// `--fork-tree` needs one of them. Without them a stream has no tree.
    func testTreeOptions() throws {
        let tree = try stream("exec --tree 4121 --tree=4121 --tree 77 --tree-process make --tree-process /tmp "
                              + "--tree-process /no/such/tool --tree-process=make --tree-process /tmp/no-such-tool")
        XCTAssertEqual(tree.tree, StreamTree(pids: [4121, 77], programs: ["make", "/private/tmp", "/no/such/tool",
                                                                       "/private/tmp/no-such-tool"],
                                             parentage: .launchedByParent))
        XCTAssertEqual(tree.options.tree, tree.tree)
        XCTAssertEqual(try stream("--fork-tree --tree-process zsh").tree,
                       StreamTree(programs: ["zsh"], parentage: .fork))
        XCTAssertNil(try stream("exec").tree)
        XCTAssertNil(try stream("exec").options.tree)
        for value in ["0", "1", "-5", "x", "1.5", "99999999999"] {
            XCTAssertEqual(usageError("stream --tree=\(value)"), "--tree needs a process ID above 1, not "
                           + "'\(value)'. Run 'macmonitor help stream'.", value)
        }
        XCTAssertEqual(usageError("stream --tree"), "--tree needs a value. Run 'macmonitor help stream'.")
        XCTAssertEqual(usageError("stream --tree-process="),
                       "--tree-process needs a program's name or path. Run 'macmonitor help stream'.")
        XCTAssertEqual(usageError("stream --tree-process no/such/tool"), "--tree-process needs a name, or a path "
                       + "that exists or starts with /, not 'no/such/tool'. Run 'macmonitor help stream'.")
        XCTAssertEqual(usageError("stream --fork-tree"),
                       "--fork-tree needs --tree or --tree-process. Run 'macmonitor help stream'.")
        XCTAssertEqual(usageError("stream --fork-tree=x --tree 77"),
                       "--fork-tree takes no value. Run 'macmonitor help stream'.")
    }

    /// A usage error is escaped for a terminal as a whole, whatever part of it was typed.
    func testUsageErrorsAreEscaped() {
        XCTAssertEqual(usageError("stream --format x\u{1B}[31m"),
                       #"--format must be text, jsonl or pretty, not 'x\x1B[31m'. Run 'macmonitor help stream'."#)
        XCTAssertEqual(usageError("stream --grep -\u{202E}"),
                       #"--grep needs a value. Use --grep=-\u{202E} for a value that starts with -. Run "#
                       + "'macmonitor help stream'.")
        XCTAssertEqual(CommandLineUsageError("a\u{07}", hint: "b\u{9B}").description, #"a\x07 b\u{9B}"#)
    }
    
    /// `--for` is at most a year. A longer one, such as 1e16 seconds, is a usage error rather than a crash.
    func testTheLongestDuration() throws {
        XCTAssertEqual(try stream("--for 8760h").duration, CommandLineParser.longestDuration)
        for value in ["1e16", "8761h", "31536001"] {
            XCTAssertEqual(usageError("stream --for=\(value)"),
                           "--for can be at most a year (8760h), not '\(value)'. Run 'macmonitor help stream'.", value)
        }
        XCTAssertEqual(StreamCommand.describe(1e16), StreamCommand.describe(CommandLineParser.longestDuration))
        XCTAssertEqual(StreamCommand.describe(-1), StreamCommand.describe(0))
        XCTAssertEqual(StreamCommand.describe(.nan), StreamCommand.describe(0))
    }
    
    /// Each filter option may be given more than once, and keeps its values in order. Bad values are usage errors.
    func testFilters() throws {
        let arguments = ["stream", "exec", "--pid", "1", "--pid=2", "--process", "curl", "--process=^/bin/",
                         "--signing-id", "^com\\.apple\\.", "--target", "\\.plist$", "--grep", "(?i)token",
                         "--predicate", "process.audit_token.euid == 0", "--predicate=event_type == 9"]
        guard case .stream(let invocation) = try CommandLineParser.parse(arguments) else { return XCTFail() }
        let filter = invocation.filter
        XCTAssertEqual(filter.pids, [1, 2])
        XCTAssertEqual(filter.processes.map(\.source), ["curl", "^/bin/"])
        XCTAssertEqual(filter.signingIDs.map(\.source), ["^com\\.apple\\."])
        XCTAssertEqual(filter.targets.map(\.source), ["\\.plist$"])
        XCTAssertEqual(filter.greps.map(\.source), ["(?i)token"])
        XCTAssertEqual(filter.predicates.map(\.source), ["process.audit_token.euid == 0", "event_type == 9"])
        XCTAssertEqual(try stream("exec").filter, StreamFilter())
        XCTAssertEqual(usageError("stream --pid=-1"),
                       "--pid needs a process ID, not '-1'. Run 'macmonitor help stream'.")
        XCTAssertEqual(usageError("stream --pid curl"),
                       "--pid needs a process ID, not 'curl'. Run 'macmonitor help stream'.")
        XCTAssertEqual(usageError("stream --target=["),
                       "--target needs a regular expression, not '['. Run 'macmonitor help stream'.")
        XCTAssertEqual(usageError("stream --predicate"), "--predicate needs a value. Run 'macmonitor help stream'.")
        XCTAssertTrue(usageError("stream --predicate=pid==")?.hasPrefix("--predicate can't read 'pid==': ") == true)
    }
    
    /// `-h` or `--help` anywhere before `--` asks for the command's help, `help`'s included. No arguments, `help`,
    /// `-h` and `--help` alone ask for the overview.
    func testHelp() throws {
        XCTAssertEqual(try parse(""), .help(command: nil))
        XCTAssertEqual(try parse("help"), .help(command: nil))
        XCTAssertEqual(try parse("-h"), .help(command: nil))
        XCTAssertEqual(try parse("--help"), .help(command: nil))
        XCTAssertEqual(try parse("help stream"), .help(command: "stream"))
        XCTAssertEqual(try parse("stream exec --format nope -h"), .help(command: "stream"))
        XCTAssertEqual(try parse("events --help"), .help(command: "events"))
        for line in ["help -h", "help --help", "help stream -h", "help -h stream"] {
            XCTAssertEqual(try parse(line), .help(command: "help"), line)
        }
        XCTAssertNil(usageError("help help"))
        XCTAssertEqual(usageError("help nope"), "Unknown command 'nope'. Run 'macmonitor help'.")
        XCTAssertEqual(usageError("help stream events"), "help takes one command at most. Run 'macmonitor help help'.")
        XCTAssertFalse(try parse("help").requiresRoot)
    }
    
    /// `version`, `--version`, and `events` need no root and take no arguments. Unknown commands and options are
    /// usage errors.
    func testOtherCommands() throws {
        XCTAssertEqual(try parse("version"), .version)
        XCTAssertEqual(try parse("--version"), .version)
        XCTAssertEqual(try parse("events"), .events)
        XCTAssertFalse(try parse("version").requiresRoot)
        XCTAssertFalse(try parse("events").requiresRoot)
        XCTAssertEqual(usageError("events exec"),
                       "events takes no arguments, not 'exec'. Run 'macmonitor help events'.")
        XCTAssertEqual(usageError("version --verbose"),
                       "version takes no arguments, not '--verbose'. Run 'macmonitor help version'.")
        XCTAssertEqual(usageError("stram"), "Unknown command 'stram'. Did you mean 'stream'? Run 'macmonitor help'.")
        XCTAssertEqual(usageError("--verbose"), "Unknown option '--verbose'. Run 'macmonitor help'.")
    }
    
    /// `schema` takes nothing, and `validate` one trace, with `--eslogger` before or after it. Neither needs root.
    /// Anything else is a usage error, exit 64, and a file name or option it repeats is escaped for a terminal.
    func testSchemaAndValidate() throws {
        XCTAssertEqual(try parse("schema"), .schema)
        XCTAssertEqual(try parse("validate trace.jsonl"), .validate(ValidateInvocation(path: "trace.jsonl")))
        for line in ["validate --eslogger trace.jsonl", "validate trace.jsonl --eslogger"] {
            XCTAssertEqual(try parse(line), .validate(ValidateInvocation(path: "trace.jsonl", mode: .eslogger)), line)
        }
        XCTAssertEqual(try parse("validate -- -h"), .validate(ValidateInvocation(path: "-h")))
        XCTAssertEqual(try parse("validate -"), .validate(ValidateInvocation(path: "-")), "Refused when it's run")
        XCTAssertEqual(try parse("validate trace.jsonl -h"), .help(command: "validate"))
        XCTAssertEqual(try parse("help schema"), .help(command: "schema"))
        XCTAssertFalse(try parse("schema").requiresRoot)
        XCTAssertFalse(try parse("validate trace.jsonl").requiresRoot)
        
        let errors = [
            "schema --pretty": "schema takes no arguments, not '--pretty'. Run 'macmonitor help schema'.",
            "schema out.json": "schema takes no arguments, not 'out.json'. Run 'macmonitor help schema'.",
            "validate": "validate needs a trace. Run 'macmonitor help validate'.",
            "validate --eslogger": "validate needs a trace. Run 'macmonitor help validate'.",
            "validate a.jsonl b.jsonl": "validate takes one trace, not also 'b.jsonl'. Run 'macmonitor help validate'.",
            "validate a.jsonl --eslogger=yes": "--eslogger takes no value. Run 'macmonitor help validate'.",
            "validate a.jsonl --strict": "Unknown option '--strict' for validate. Run 'macmonitor help validate'.",
            "validate a.jsonl b\u{1B}]0;x\u{07}.jsonl":
                #"validate takes one trace, not also 'b\x1B]0;x\x07.jsonl'. Run 'macmonitor help validate'."#,
            "validate a.jsonl --x\u{1B}[31m":
                #"Unknown option '--x\x1B[31m' for validate. Run 'macmonitor help validate'."#
        ]
        for (line, message) in errors {
            XCTAssertEqual(usageError(line), message, line)
            XCTAssertThrowsError(try parse(line)) { XCTAssertEqual(CommandLineFailure.parsing($0).exit, .usage, line) }
        }
    }
    
    /// Every command parses as itself, and the overview lists it and names the commands that need root. The help for
    /// stream, validate, mute and indicators names every option they take.
    func testTheHelpMatchesTheCommands() throws {
        XCTAssertTrue(CommandLineHelp.text(for: nil).contains(" stream, mute and indicators need root: run them with "
                                                               + "sudo, or "
                                                               + "allow them without sudo in Mac Monitor > Settings "
                                                               + "> Command Line."))
        let lines: [CommandLineCommand: String] = [.mute: "mute list", .indicators: "indicators list",
                                                   .validate: "validate trace.jsonl", .completion: "completion zsh",
                                                   .update: "update check"]
        for command in CommandLineCommand.allCases {
            let invocation = try parse(lines[command] ?? command.rawValue)
            XCTAssertEqual(invocation.id, command)
            XCTAssertEqual(invocation.command, command.rawValue)
            XCTAssertTrue(CommandLineHelp.text(for: nil).contains("  \(command.rawValue)"))
        }
        let options: [CommandLineCommand: [CommandLineOption]] = [
            .stream: CommandLineOption.stream, .validate: CommandLineOption.validate,
            .mute: MuteInvocation.Name.allCases.flatMap(CommandLineOption.mute),
            .indicators: IndicatorInvocation.Name.allCases.flatMap(CommandLineOption.indicators)
        ]
        for (command, options) in options {
            let help = CommandLineHelp.text(for: command.rawValue)
            for name in Set(options.map(\.name)) {
                /// The whole option, so --for doesn't count as named by --format.
                let whole = "(?<![-\\w])\(NSRegularExpression.escapedPattern(for: name))(?![-\\w])"
                XCTAssertNotNil(help.range(of: whole, options: .regularExpression), "\(command.rawValue) \(name)")
            }
        }
    }
    
    /// `events` lists every supported event once, by short and full name, with the defaults marked. The flow events
    /// are listed and never a default.
    func testTheEventList() {
        let lines = CommandLineHelp.eventList().split(separator: "\n")
        XCTAssertEqual(lines.count, supportedEvents.count + MacMonitorEvent.allCases.count)
        XCTAssertTrue(lines.contains { $0.hasPrefix("* exec ") && $0.hasSuffix(" ES_EVENT_TYPE_NOTIFY_EXEC") })
        XCTAssertTrue(lines.contains { $0.hasPrefix("  open ") && $0.hasSuffix(" ES_EVENT_TYPE_NOTIFY_OPEN") })
        XCTAssertTrue(lines.contains { $0.hasPrefix("  new_flow ") && $0.hasSuffix(" new_flow") })
        XCTAssertTrue(lines.contains { $0.hasPrefix("  flow_closed ") && $0.hasSuffix(" flow_closed") })
        XCTAssertEqual(lines.filter { $0.hasPrefix("*") }.count, Set(defaultEventSubscriptions.map(\.rawValue)).count)
        XCTAssertEqual(CommandLineHelp.eventList(legend: true),
                       CommandLineHelp.eventList() + "\n* streamed by 'sudo macmonitor stream' with no EVENT\n")
    }
    
    /// `completion` takes one shell it knows.
    func testCompletion() throws {
        XCTAssertEqual(try parse("completion zsh"), .completion(.zsh))
        XCTAssertEqual(try parse("completion bash"), .completion(.bash))
        XCTAssertFalse(try parse("completion zsh").requiresRoot)
        XCTAssertEqual(usageError("completion"),
                       "completion needs a shell: zsh or bash. Run 'macmonitor help completion'.")
        XCTAssertEqual(usageError("completion zsh bash"),
                       "completion zsh takes no arguments, not 'bash'. Run 'macmonitor help completion'.")
    }
}
