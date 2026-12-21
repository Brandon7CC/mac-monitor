//
//  IndicatorCollectionCommandLineTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Predicates that name collections on the command line
/// Pins how `indicators add` and `indicators edit` check a predicate that names a collection before asking the
/// Security Extension: the Mac's collections are the Security Extension's, so each one named stands in as one string.
/// A use written the wrong way, or a predicate the Security Extension can't run whatever the collection holds, is
/// refused at once. Whether the Mac has the collection is the Security Extension's to say.
final class IndicatorCollectionCommandLineTests: XCTestCase {
    /// An exec from one of the launch folders.
    private static let uses = CompiledIndicatorsTests.everyExec + " AND target_path IN $launch_folders"

    /// - Parameter arguments: The arguments after `indicators`.
    /// - Returns: The usage error's message, or `nil` when it parses.
    private func usageError(_ arguments: String...) -> String? {
        thrown(CommandLineUsageError.self) { try CommandLineParser.parse(["indicators"] + arguments) }?.message
    }

    /// A predicate that uses a collection the right way is added or edited, whether or not the Mac has it.
    func testAUseIsLeftToTheSecurityExtension() throws {
        XCTAssertEqual(try CommandLineParser.parse(["indicators", "add", "--name", "Launch", "--predicate", Self.uses]),
                       .indicators(.add(name: "Launch", predicate: Self.uses, severity: .medium)))
        let either = CompiledIndicatorsTests.everyExec + " AND (target_path IN $a OR ANY event.exec.args IN $b)"
        XCTAssertNil(usageError("add", "--name", "Either", "--predicate", either))
        XCTAssertNil(usageError("edit", "Launch", "--predicate", Self.uses))
    }

    /// A use written the wrong way is refused as the Security Extension refuses it, and so is a predicate it can't
    /// run for another reason, such as naming no event type.
    func testAWrongUseIsRefusedAtOnce() {
        let refused = "The Security Extension can't run the predicate. "
        XCTAssertEqual(usageError("add", "--name", "Lower", "--predicate",
                                  CompiledIndicatorsTests.everyExec + " AND target_path in $launch_folders"),
                       refused + "Write IN in capitals before $launch_folders, as in target_path IN $launch_folders.")
        XCTAssertEqual(usageError("edit", "Launch", "--predicate",
                                  CompiledIndicatorsTests.everyExec + " AND target_path == $launch_folders"),
                       refused + "$launch_folders is a collection, used only after IN, as in target_path IN "
                       + "$launch_folders.")
        XCTAssertEqual(usageError("add", "--name", "Untyped", "--predicate", "target_path IN $launch_folders"),
                       refused + SensorProblem.untyped.description)
    }
}
