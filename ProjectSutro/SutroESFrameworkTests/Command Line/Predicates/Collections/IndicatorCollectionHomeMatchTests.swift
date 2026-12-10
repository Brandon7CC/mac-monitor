//
//  IndicatorCollectionHomeMatchTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/10/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Home kinds match one user's folder
/// Pins what a home kind's expansion matches, in the Security Extension's compiled set and in Mac Monitor's own
/// matching alike: a path in root's home or in one user's folder in `/Users`, never deeper, and never a path that
/// repeats the value deeper down.
final class IndicatorCollectionHomeMatchTests: XCTestCase {
    /// Each home kind, and whether each path should match it.
    private static let cases: [(entry: IndicatorCollection.Entry, paths: [String: Bool])] = [
        (.init(.home, ".zshrc"), [
            "/Users/a/.zshrc": true,
            "/private/var/root/.zshrc": true,
            "/Users/a/src/.zshrc": false,
            "/Users/.zshrc": false,
            "/Users/a/.zshrc.bak": false,
        ]),
        (.init(.homeSubpath, "Library/LaunchAgents"), [
            "/Users/a/Library/LaunchAgents": true,
            "/Users/a/Library/LaunchAgents/com.example.plist": true,
            "/private/var/root/Library/LaunchAgents/com.example.plist": true,
            "/Users/a/proj/Library/LaunchAgents/com.example.plist": false,
            "/Users/a/Library/LaunchAgents/old/Library/LaunchAgents/com.example.plist": false,
            "/Users/a/Library/LaunchAgentsOld/com.example.plist": false,
        ]),
        (.init(.homePrefix, "Library/Caches/"), [
            "/Users/a/Library/Caches/com.example/data": true,
            "/private/var/root/Library/Caches/x": true,
            "/Users/a/b/Library/Caches/x": false,
        ]),
    ]

    /// Every path matches as its case says, in both engines, and the case-insensitive collection's `[c]` reaches
    /// both of its patterns.
    func testEachHomeKindMatchesOneUsersFolder() throws {
        for (entry, paths) in Self.cases {
            for caseInsensitive in [false, true] {
                let twin = try expanded(entry, caseInsensitive: caseInsensitive)
                let compiled = CompiledIndicators([twin])
                for (path, matches) in paths.sorted(by: { $0.key < $1.key }) {
                    let label = "\(entry.kind.rawValue) \(entry.value) on \(path), case-insensitive \(caseInsensitive)"
                    let message = try close(caseInsensitive ? path.uppercased() : path)
                    var values = MessageValueCache()
                    let evaluation = compiled.evaluate(message, values: &values)
                    XCTAssertEqual(evaluation.undetermined, [], label)
                    XCTAssertEqual(!evaluation.hits.isEmpty, matches, label)
                    try withEventStore([message]) { _, stored in
                        XCTAssertEqual(!IndicatorMatcher([twin]).matches(stored[0]).isEmpty, matches, label)
                    }
                }
            }
        }
    }

    /// An indicator of someone's own that runs on a modified close in one entry's collection, written out.
    ///
    /// - Parameters:
    ///   - entry: The collection's one entry.
    ///   - caseInsensitive: Does the collection ignore case?
    /// - Returns: The indicator with its rule written out.
    /// - Throws: When the rule can't be expanded.
    private func expanded(_ entry: IndicatorCollection.Entry, caseInsensitive: Bool) throws -> Indicator {
        let collection = IndicatorCollection(name: "paths", holds: .paths, caseInsensitive: caseInsensitive,
                                             entries: [entry])
        let uses = ownIndicator("Home", #"es_event_type == "ES_EVENT_TYPE_NOTIFY_CLOSE" AND target_path IN $paths"#)
        return try uses.expanded(with: IndicatorCollections([collection]))
    }

    /// - Parameter path: Its target's path.
    /// - Returns: The synthetic corpus's first close, modified, of the path.
    /// - Throws: The error making the corpus, or a failure when it has no close.
    private func close(_ path: String) throws -> Message {
        var message = try XCTUnwrap(SyntheticCorpus.records().map(\.message)
            .first { $0.es_event_type == "ES_EVENT_TYPE_NOTIFY_CLOSE" })
        message.target_path = path
        return message
    }
}
