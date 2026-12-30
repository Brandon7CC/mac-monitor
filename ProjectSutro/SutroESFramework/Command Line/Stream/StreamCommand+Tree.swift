//
//  StreamCommand+Tree.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - Process tree
/// `macmonitor stream --tree`: batches that come before the answer are held, and written only once it echoes the
/// tree (``StreamStarted/tree``). An older Security Extension streams every process.
extension StreamCommand {
    /// The failure for a stream whose Security Extension didn't echo the tree it asked for. Its held batches hold
    /// every process's events, so ending the stream with it drops them. Call on the command's queue.
    ///
    /// - Parameter reply: The answer to the stream request.
    /// - Returns: ``CommandLineFailure/olderSecurityExtension`` (exit 69), or `nil` for a stream that asked for no
    ///   tree or whose tree was echoed.
    func treeFailure(_ reply: StreamReply) -> CommandLineFailure? {
        guard heldBatches != nil, let stream = reply.stream, stream.tree == nil else { return nil }
        return .olderSecurityExtension
    }

    /// Write the batches held before the answer, in the order they came, as any later batch is written, and reply to
    /// each. Call on the command's queue once the answer has been handled.
    func writeHeldBatches() {
        let held = heldBatches ?? []
        heldBatches = nil
        for batch in held {
            if completion != nil { write(batch.events) }
            batch.reply()
        }
    }

    /// Reply to the batches held before the answer, and keep their events to write if it still comes. The Security
    /// Extension answers a stop only once every batch it sent is answered, so a stop before the answer would wait
    /// out its timeout. Call on the command's queue once a stop has been asked for.
    func answerHeldBatches() {
        heldBatches = heldBatches?.map { batch in
            batch.reply()
            return (batch.events, {})
        }
    }

    /// What the banner adds for the trees a stream follows.
    ///
    /// - Parameter tree: ``StreamStarted/tree``.
    /// - Returns: Such as " for the tree of 4121 (zsh), following Launched by parent,". A root's program name is the
    ///   last part of its executable's path, when it can be read.
    static func describe(_ tree: StreamTree) -> String {
        let roots = tree.pids.map { pid in
            let name = ProcessPath.of(pid).map { URL(fileURLWithPath: $0).lastPathComponent }
            return name.map { "\(pid) (\(TerminalSafeText.text($0)))" } ?? "\(pid)"
        }
        let parts = roots + tree.programs.map { "each new \(TerminalSafeText.text($0))" }
        let listed = parts.count > 1 ? parts.dropLast().joined(separator: ", ") + " and " + (parts.last ?? "")
            : parts.joined()
        let noun = parts.count == 1 && tree.programs.isEmpty ? "tree" : "trees"
        let parents = tree.followed == .fork ? "fork parents" : "Launched by parent"
        return " for the \(noun) of \(listed), following \(parents),"
    }

    /// What the closing line adds after the events written.
    ///
    /// - Parameters:
    ///   - filtered: The events the filters left out.
    ///   - outsideTree: ``StreamSummary/outsideTree``: `nil` for a stream of every process.
    /// - Returns: Such as " (3 filtered out, 12 outside the tree)", or "" for neither.
    static func writtenDetail(filtered: Int, outsideTree: Int?) -> String {
        let parts = [filtered > 0 ? "\(filtered) filtered out" : nil, outsideTree.map { "\($0) outside the tree" }]
            .compactMap { $0 }
        return parts.isEmpty ? "" : " (\(parts.joined(separator: ", ")))"
    }
}
