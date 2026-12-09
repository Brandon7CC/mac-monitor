//
//  StreamSummaryFileTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/8/26.
//

import XCTest
import os
@testable import SutroESFramework


// MARK: - The summary's file
/// `--summary FILE`: opened and emptied before the stream, written once, refused with exit 73 when it can't be
/// opened, and given to the user who ran `sudo`.
final class StreamSummaryFileTests: XCTestCase {
    private var directory: URL!

    override func setUpWithError() throws {
        try super.setUpWithError()
        directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try FileManager.default.removeItem(at: directory)
        try super.tearDownWithError()
    }

    /// A summary to write.
    ///
    /// - Parameter written: Its count of events written.
    /// - Returns: The summary.
    private func summary(written: Int) -> StreamEndSummary {
        StreamEndSummary(ending: .count, signal: nil, drainCompleted: true, exitStatus: 0, failure: nil,
                         toolVersion: "3.4.0 (1)", sensorVersion: nil, startedAt: nil,
                         endedAt: Date(timeIntervalSince1970: 1_796_749_471),
                         counts: StreamPipeline.Counts(written: written), sensorSummary: nil)
    }

    /// A new file is created, and only the first summary is written.
    func testTheFirstSummaryIsWrittenOnce() throws {
        let url = directory.appendingPathComponent("summary.json")
        let file = try StreamSummaryFile(path: url.path)
        XCTAssertEqual(try Data(contentsOf: url), Data(), "Created before the stream starts.")
        XCTAssertNil(file.write(summary(written: 1)))
        XCTAssertNil(file.write(summary(written: 2)))
        XCTAssertEqual(try Data(contentsOf: url), summary(written: 1).line)
    }

    /// An existing file is emptied as it's opened, so an earlier run's summary never reads as this one's.
    func testAnExistingFileIsEmptied() throws {
        let url = directory.appendingPathComponent("summary.json")
        try Data(String(repeating: "stale ", count: 100).utf8).write(to: url)
        _ = try StreamSummaryFile(path: url.path)
        XCTAssertEqual(try Data(contentsOf: url), Data())
    }

    /// A file that can't be opened stops `macmonitor` with exit 73 and says why.
    func testAnUnwritablePathIsCantCreate() {
        for path in [directory.path, directory.appendingPathComponent("missing/summary.json").path] {
            XCTAssertThrowsError(try StreamSummaryFile(path: path), path) { error in
                let failure = error as? CommandLineFailure
                XCTAssertEqual(failure?.exit, .cantCreate)
                XCTAssertEqual(failure?.message.hasPrefix("The summary file '\(path)' can't be written: "), true)
            }
        }
    }

    /// A symbolic link is refused, so `macmonitor` under `sudo` never empties or writes the file it points to.
    func testASymbolicLinkIsRefused() throws {
        let target = directory.appendingPathComponent("target")
        try Data("kept".utf8).write(to: target)
        for (name, destination) in [("link.json", target.path), ("dangling.json", "missing")] {
            let link = directory.appendingPathComponent(name)
            try FileManager.default.createSymbolicLink(atPath: link.path, withDestinationPath: destination)
            XCTAssertThrowsError(try StreamSummaryFile(path: link.path), name) { error in
                let failure = error as? CommandLineFailure
                XCTAssertEqual(failure?.exit, .cantCreate, name)
                XCTAssertEqual(failure?.message, "The summary file '\(link.path)' can't be written: it's a symbolic "
                               + "link.", name)
            }
        }
        XCTAssertEqual(try Data(contentsOf: target), Data("kept".utf8))
    }

    /// A hard link, as another user can make to a file root owns, is refused before it's emptied.
    func testAHardLinkIsRefused() throws {
        let target = directory.appendingPathComponent("target")
        try Data("kept".utf8).write(to: target)
        let link = directory.appendingPathComponent("link.json")
        try FileManager.default.linkItem(at: target, to: link)
        XCTAssertThrowsError(try StreamSummaryFile(path: link.path)) { error in
            XCTAssertEqual((error as? CommandLineFailure)?.message,
                           "The summary file '\(link.path)' can't be written: it has another hard link.")
        }
        XCTAssertEqual(try Data(contentsOf: target), Data("kept".utf8))
    }

    /// A FIFO is refused at once, with or without a reader, rather than waiting for one.
    func testAFIFOIsRefused() throws {
        let fifo = directory.appendingPathComponent("fifo.json")
        XCTAssertEqual(mkfifo(fifo.path, 0o644), 0)
        let opened = expectation(description: "opened")
        let result = OSAllocatedUnfairLock<Result<StreamSummaryFile, Error>?>(initialState: nil)
        DispatchQueue.global().async {
            result.withLock { $0 = Result { try StreamSummaryFile(path: fifo.path) } }
            opened.fulfill()
        }
        wait(for: [opened], timeout: 2)
        guard case .failure(let error) = result.withLock({ $0 }) else { return XCTFail("A FIFO was opened.") }
        XCTAssertEqual((error as? CommandLineFailure)?.message,
                       "The summary file '\(fifo.path)' can't be written: it isn't a regular file.")
    }

    /// A folder on the way that's a symbolic link loop says why, not that the file is a link.
    func testALoopOnTheWayIsntCalledALink() throws {
        let loop = directory.appendingPathComponent("loop")
        try FileManager.default.createSymbolicLink(atPath: loop.path, withDestinationPath: "loop")
        let path = loop.appendingPathComponent("out.json").path
        XCTAssertThrowsError(try StreamSummaryFile(path: path)) { error in
            XCTAssertEqual((error as? CommandLineFailure)?.message,
                           "The summary file '\(path)' can't be written: \(String(cString: strerror(ELOOP))).")
        }
    }

    /// A file it creates goes to the owner given.
    func testACreatedFileGoesToItsOwner() throws {
        let url = directory.appendingPathComponent("summary.json")
        _ = try StreamSummaryFile(path: url.path, owner: (getuid(), getgid()))
        let attributes = try FileManager.default.attributesOfItem(atPath: url.path)
        XCTAssertEqual((attributes[.ownerAccountID] as? NSNumber)?.uint32Value, getuid())
        XCTAssertEqual((attributes[.posixPermissions] as? NSNumber)?.intValue, 0o644)
    }

    /// The owner is the user who ran `sudo`, only when both IDs read.
    func testSudoOwner() {
        XCTAssertEqual(StreamSummaryFile.sudoOwner(in: ["SUDO_UID": "501", "SUDO_GID": "20"]).map { [$0.uid, $0.gid] },
                       [501, 20])
        XCTAssertNil(StreamSummaryFile.sudoOwner(in: ["SUDO_UID": "501"]))
        XCTAssertNil(StreamSummaryFile.sudoOwner(in: ["SUDO_UID": "me", "SUDO_GID": "20"]))
        XCTAssertNil(StreamSummaryFile.sudoOwner(in: [:]))
    }
}
