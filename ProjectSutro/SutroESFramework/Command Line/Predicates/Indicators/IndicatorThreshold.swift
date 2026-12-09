//
//  IndicatorThreshold.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - Thresholds
/// An indicator's rule that counts events: a predicate on one event's record that a number of events must match
/// within a time window, counted apart for each value of its `by` key paths. Only the event whose match reaches the
/// count is tagged, never the matches before it, and that key's count then starts over. A pack ships one as an
/// indicator of `kind` `threshold`:
///
/// ```json
/// { "kind": "threshold", "threshold": { "predicate": "...", "matches": 10, "within": 60,
///   "by": ["process.audit_token.pid", "process.audit_token.pidversion"], "suppress": 3600 } }
/// ```
public struct IndicatorThreshold: Codable, Hashable, Sendable {
    /// The predicate each event it counts matches, as a rule on one event takes one.
    public var predicate: String
    /// How many matches within the window tag an event.
    public var matches: Int
    /// The window, in seconds. The matches counted together span less than it, so a match exactly a window after
    /// another is never counted with it, where a sequence's step may come exactly a window after its first.
    public var within: Int
    /// The key paths whose values the events it counts share, such as a process's audit token's `pid` and
    /// `pidversion`, which together name one process. None counts every match on the Mac together. Each match's
    /// values are hashed whole, with no budget, so a long string, such as a command line, costs every match.
    public var by: [String]
    /// How many seconds a key stays quiet once it tags, or `nil` to count again at once. Its matches in that time
    /// aren't counted, and the time runs from its latest match, the tagged one or a later one handed over late.
    public var suppress: Int?

    /// - Parameters:
    ///   - predicate: The predicate each event it counts matches.
    ///   - matches: How many matches within the window tag an event.
    ///   - within: The window, in seconds.
    ///   - by: The key paths whose values the events it counts share.
    ///   - suppress: How many seconds a key stays quiet once it tags, or `nil` to count again at once.
    public init(predicate: String, matches: Int, within: Int, by: [String] = [], suppress: Int? = nil) {
        (self.predicate, self.matches, self.within, self.by, self.suppress) = (predicate, matches, within, by, suppress)
    }

    /// Its keys as it's saved and shipped. Each name is only here, so renaming one changes nothing else.
    private enum CodingKeys: String, CodingKey {
        case predicate, matches, within, by, suppress
    }

    /// Decode a threshold. One without `by` counts every match together, and one without `suppress` counts again
    /// at once. `by` is always written, and `suppress` only when it's set.
    ///
    /// - Parameter decoder: The decoder.
    /// - Throws: When its predicate, count or window is missing, or a key isn't what it should be.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        predicate = try container.decode(String.self, forKey: .predicate)
        matches = try container.decode(Int.self, forKey: .matches)
        within = try container.decode(Int.self, forKey: .within)
        by = try container.decodeIfPresent([String].self, forKey: .by) ?? []
        suppress = try container.decodeIfPresent(Int.self, forKey: .suppress)
    }
}


// MARK: - Text
public extension IndicatorThreshold {
    /// Its count, window, keys and suppression in a line, as `show`, Event Facts and the editor head its predicate
    /// with: "10 matches within 1 minute, counted by process.audit_token.pid, process.audit_token.pidversion,
    /// suppressed for 1 hour after a tag".
    var summary: String {
        let keys = by.isEmpty ? "" : ", counted by \(by.joined(separator: ", "))"
        let quiet = suppress.map { ", suppressed for \(Self.duration($0)) after a tag" } ?? ""
        return "\(Self.counted(matches, "match", "matches")) within \(Self.duration(within))\(keys)\(quiet)"
    }

    /// - Parameter seconds: A window, in seconds.
    /// - Returns: It in the largest unit that holds it whole: "1 minute", "2 hours" or "90 seconds".
    static func duration(_ seconds: Int) -> String {
        guard seconds != 0 else { return counted(0, "second", "seconds") }
        if seconds % 3_600 == 0 { return counted(seconds / 3_600, "hour", "hours") }
        if seconds % 60 == 0 { return counted(seconds / 60, "minute", "minutes") }
        return counted(seconds, "second", "seconds")
    }

    /// - Parameters:
    ///   - count: How many.
    ///   - one: The noun for one.
    ///   - many: The noun for any other count.
    /// - Returns: Such as "1 minute" or "10 matches".
    private static func counted(_ count: Int, _ one: String, _ many: String) -> String {
        "\(count) \(count == 1 ? one : many)"
    }
}
