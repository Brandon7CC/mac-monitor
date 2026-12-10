//
//  PredicateCollectionRefusalTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Collections outside an indicator's predicate
/// Pins that only an indicator's predicate names a collection. `macmonitor stream --predicate` and the event tables'
/// search refuse `IN $name`, saying so and what to write instead: a stream points to `--indicator`, which streams the
/// events the Security Extension matched an indicator that uses it with. A `SUBQUERY`'s own variable isn't a
/// collection.
final class PredicateCollectionRefusalTests: XCTestCase {
    /// - Parameters:
    ///   - predicate: A predicate.
    ///   - audience: Who it's for.
    /// - Returns: The usage error's message, or `nil` when it's read.
    private func refusal(_ predicate: String, for audience: PredicateAudience) -> String? {
        thrown(CommandLineUsageError.self) { try StreamFilter.Predicate(predicate, for: audience) }?.message
    }

    /// A stream's `--predicate` that names a collection is refused, pointing to `--indicator`.
    func testAStreamPointsToIndicator() {
        let message = thrown(CommandLineUsageError.self) {
            try CommandLineParser.parse(["stream", "--predicate", "target_path IN $launch_folders"])
        }?.message
        XCTAssertEqual(message, """
            --predicate can't use IN $launch_folders: only an indicator's predicate names a collection. Stream an \
            indicator that uses it with --indicator NAME, or write its values as a set, as in target_path IN \
            {"/bin/sh", "/bin/zsh"}.
            """)
        XCTAssertEqual(refusal(#"ANY event.exec.args IN $programs AND event_type == 9"#, for: .commandLine)?
            .hasPrefix("--predicate can't use IN $programs: "), true)
    }

    /// The search refuses one too, saying to write the values out, and an indicator's predicate, read only once its
    /// uses are expanded, isn't refused this way.
    func testTheSearchSaysToWriteTheValues() {
        XCTAssertEqual(refusal("target_path IN $launch_folders", for: .search), """
            The predicate can't use IN $launch_folders: only an indicator's predicate names a collection. Write its \
            values as a set, as in target_path IN {"/bin/sh", "/bin/zsh"}.
            """)
        XCTAssertEqual(refusal("target_path IN $launch_folders", for: .indicator)?.contains("only an indicator"), false)
        XCTAssertNil(refusal(#"SUBQUERY(event.exec.fds, $fd, $fd.fd IN {0, 1}).@count > 0"#, for: .commandLine))
    }
}
