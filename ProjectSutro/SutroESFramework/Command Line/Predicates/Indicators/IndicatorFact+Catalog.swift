//
//  IndicatorFact+Catalog.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/11/26.
//

import Foundation


// MARK: - Which facts
/// Which of a record's key paths Start from an Event offers, and what it calls them. A hand list names the facts each
/// event shows first. The key paths the shipped indicators read come under More Facts. A process's pid, its session
/// and the like are never offered as values, as they name one process or run only.
public enum IndicatorFactCatalog {
    /// The facts listed first, in order, with their labels.
    static let listed: [(keyPath: String, label: String)] = [
        ("event.exec.target.executable.path", "Program"),
        ("event.exec.target.executable.name", "Program name"),
        ("event.exec.target.signing_id", "Signing ID"),
        ("event.exec.target.team_id", "Team ID"),
        ("event.exec.target.codesigning_type", "Signing type"),
        ("event.exec.target.is_adhoc_signed", "Adhoc signed"),
        ("event.exec.target.euid", "User"),
        ("event.exec.target.ruid", "Real user"),
        ("event.exec.command_line", "Command line"),
        ("event.exec.executable_age_ms", "Executable age (ms)"),
        ("event.exec.launched_by_parent.path", "Launched by"),
        ("target_path", "Path"),
        ("event.close.modified", "Modified"),
        ("event.close.file_type", "File type"),
        ("event.close.mach_o_type", "Mach-O type"),
        ("event.close.target.name", "File name"),
        ("event.create.is_quarantined", "Quarantined"),
        ("event.deleteextattr.extattr", "Attribute"),
        ("event.setextattr.extattr", "Attribute"),
        ("event.mmap.protection", "Protection"),
        ("event.rename.file_type", "File type"),
        ("event.new_flow.remote_hostname", "Host"),
        ("event.new_flow.remote_address_scope", "Address scope"),
        ("event.new_flow.socket_protocol_string", "Protocol"),
        ("event.new_flow.direction", "Direction"),
        ("event.iokit_open.user_client_class", "User client class"),
        ("event.iokit_open.driver_bundle_id", "Driver"),
        ("event.xpc_connect.service_name", "Service"),
        ("event.xpc_connect.service_domain_type_string", "Domain"),
        ("process.executable.path", "Process"),
        ("process.executable.name", "Process name"),
        ("process.signing_id", "Process signing ID"),
        ("process.team_id", "Process team ID"),
        ("process.is_platform_binary", "Process is a platform binary"),
        ("process.is_adhoc_signed", "Process is adhoc signed"),
        ("process.codesigning_type", "Process signing type"),
        ("process.file_quarantine_type", "Process quarantine")
    ]

    /// The listed facts' labels, by key path.
    public static let labels: [String: String] = Dictionary(listed.map { ($0.keyPath, $0.label) }) { first, _ in first }

    /// An exec's own words for the process that ran it.
    static let execLabels = [
        "process.executable.path": "Run by",
        "process.executable.name": "Run by name",
        "process.signing_id": "Run by signing ID"
    ]

    /// The last keys that name one process, run or moment rather than what it is.
    private static let excludedLastKeys: Set<String> = [
        "pid", "pidversion", "ppid", "original_ppid", "session_id", "group_id", "seq_num", "global_seq_num",
        "mach_time", "time", "thread_id"
    ]

    /// Is a key path never offered? One in an audit token, one whose last key names one process or moment, and the
    /// record's own id, time and version.
    ///
    /// - Parameter keyPath: A record key path.
    /// - Returns: Whether it's left out.
    public static func excluded(_ keyPath: String) -> Bool {
        let keys = keyPath.split(separator: ".")
        if keys.contains(where: { $0.contains("audit_token") }) { return true }
        if keys.count == 1, ["id", "time", "version"].contains(keys[0]) { return true }
        return keys.last.map { excludedLastKeys.contains(String($0)) } ?? true
    }

    /// The key paths the shipped indicators read, which decide what More Facts offers.
    public static let shippedKeyPaths: Set<String> = Set(Indicator.defaults.flatMap { indicator in
        indicator.rule.predicates.flatMap { written in
            PredicateText.tokens(in: written.predicate).filter { $0.kind == .keyPath }.map { token in
                PredicateText.keys(of: token).map { $0.hasPrefix("#") ? String($0.dropFirst()) : $0 }
                    .joined(separator: ".")
            }
        }
    })

    /// The fact an event is about, which starts ticked: an exec's program, a flow's host, or the target path of any
    /// other event that has one.
    ///
    /// - Parameters:
    ///   - eventKey: The event's key under `event`, as `exec`.
    ///   - record: The event's record.
    /// - Returns: The subject's key path, or `nil` for none.
    public static func subject(eventKey: String, record: [String: Any]) -> String? {
        let candidates = switch eventKey {
        case "exec": ["event.exec.target.executable.path"]
        case "new_flow": ["event.new_flow.remote_hostname"]
        default: ["target_path"]
        }
        return candidates.first { (value(at: $0, in: record) as? String)?.isEmpty == false }
    }

    /// - Parameters:
    ///   - keyPath: A key path.
    ///   - eventKey: The event's key under `event`.
    /// - Returns: Does it repeat another of the event's facts? An exec's `target_path` is its program, which the store
    ///   sets it to.
    static func repeats(_ keyPath: String, eventKey: String) -> Bool {
        eventKey == "exec" && keyPath == "target_path"
    }

    /// - Parameters:
    ///   - keyPath: A key path.
    ///   - eventKey: The event's key under `event`.
    /// - Returns: What the picker calls it: the hand list's label, an exec's own word for its process, or the last
    ///   key with spaces for underscores.
    static func label(for keyPath: String, eventKey: String) -> String {
        if eventKey == "exec", let label = execLabels[keyPath] { return label }
        return labels[keyPath] ?? humanized(String(keyPath.split(separator: ".").last ?? ""))
    }

    /// - Parameter name: A key or a name, as `download_tool_names`.
    /// - Returns: It in words, as "Download tool names".
    static func humanized(_ name: String) -> String {
        let words = name.replacingOccurrences(of: "_", with: " ")
        return words.prefix(1).uppercased() + words.dropFirst()
    }

    /// - Parameters:
    ///   - keyPath: A key path.
    ///   - record: A record.
    /// - Returns: The value at it, or `nil` when a key on the way is missing or isn't an object. The store writes
    ///   "Not supported" for an event with no target path (``MessageValues/notSupported``), which is `nil` too.
    static func value(at keyPath: String, in record: [String: Any]) -> Any? {
        var current: Any? = record
        for key in keyPath.split(separator: ".") {
            guard let object = current as? [String: Any] else { return nil }
            current = object[String(key)]
        }
        return current as? String == MessageValues.notSupported ? nil : current
    }
}


// MARK: - Standard descriptors
extension IndicatorFactCatalog {
    /// The standard descriptors, by number, as a fact names them.
    static let standardStreams = [(0, "Standard input"), (1, "Standard output"), (2, "Standard error")]

    /// What a fact says a standard descriptor is, by its type. A vnode is a file, or a terminal, which is a device
    /// file, so it says both.
    static let descriptorTypes = ["PROX_FDTYPE_PIPE": "a pipe", "PROX_FDTYPE_SOCKET": "a socket",
                                  "PROX_FDTYPE_VNODE": "a file or terminal"]

    /// The facts on an exec's standard input, output and error: one for each the exec recorded as a pipe, a socket
    /// or a file. Each writes the `SUBQUERY` that matches that descriptor's number and type, as in
    /// `SUBQUERY(event.exec.fds, $fd, $fd.fd == 0 AND $fd.type == "PROX_FDTYPE_PIPE").@count > 0`. Its value is the
    /// type, and it has no comparisons.
    ///
    /// - Parameter record: An exec's record.
    /// - Returns: The facts, in descriptor order. None for a record with no descriptors.
    static func descriptorFacts(in record: [String: Any]) -> [IndicatorFact] {
        guard let fds = value(at: "event.exec.fds", in: record) as? [[String: Any]] else { return [] }
        return standardStreams.compactMap { number, name in
            guard let type = fds.first(where: { $0["fd"] as? Int == number })?["type"] as? String,
                  let words = descriptorTypes[type] else { return nil }
            let clause = "SUBQUERY(event.exec.fds, $fd, $fd.fd == \(number) AND $fd.type == "
                + "\(IndicatorValue.literal(type[...]))).@count > 0"
            return IndicatorFact(keyPath: "event.exec.fds", label: "\(name) is \(words)", value: .string(type),
                                 comparisons: [], fixedClause: clause)
        }
    }
}
