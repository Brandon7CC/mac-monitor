//
//  StreamCommand+Wording.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - Wording
extension StreamCommand {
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
}
