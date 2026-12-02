//
//  FileScannerScriptTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 11/26/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - The scripts execs run
/// Pins how the scanner answers for scripts, with the stand-in rules (``standInRules()``): bytes an exec already read
/// are scanned in memory, a result is remembered with the rule files that ran and answers a request for those or
/// fewer, an exec looks a script up ignoring the change time a chmod leaves, a close that writes it again forgets that
/// answer, and a script Endpoint Security names that wasn't read is answered from memory alone.
final class FileScannerScriptTests: XCTestCase {
    /// The bytes an exec read are scanned in memory, with the rule files asked for, and XPScripts.yr too for a #! line
    /// that osascript runs. The file isn't read again: here it's gone.
    func testBytesReadAreScannedInMemory() throws {
        let scanner = try makeScanner()
        scanner.acquire()
        defer { scanner.release() }
        let text = "main-marker script-marker"
        let file = try scannedFile(text, name: "tool")
        XCTAssertEqual(unlink(file.path), 0)
        let job = FileScanner.Job(bytes: Data(text.utf8), info: file.info, files: [.xprotect])
        XCTAssertEqual(scan(job, with: scanner)?.rules, ["Main"])
        let jxa = "#!/usr/bin/osascript -l JavaScript\n" + text
        let other = try scannedFile(jxa, name: "jxa")
        let both = FileScanner.Job(bytes: Data(jxa.utf8), info: other.info, files: [.xprotect])
        XCTAssertEqual(scan(both, with: scanner)?.rules, ["Main", "Script"])
    }

    /// An exec looks its script up by device, inode, size and modification time. After a chmod, which changes only
    /// the change time, the close's result still answers it, while a close of that version would be scanned.
    func testAnExecIgnoresTheChangeTime() throws {
        let scanner = try makeScanner()
        scanner.acquire()
        defer { scanner.release() }
        let text = "#!/bin/sh\nmain-marker"
        let file = try scannedFile(text, name: "tool")
        XCTAssertEqual(scan(scanJob(file), with: scanner)?.rules, ["Main"])
        Thread.sleep(forTimeInterval: 0.01)
        XCTAssertEqual(chmod(file.path, 0o755), 0)
        var changed = stat()
        XCTAssertEqual(stat(file.path, &changed), 0)
        XCTAssertNotEqual(FileScanVersion(changed), FileScanVersion(file.info), "The chmod changed the ctime.")
        let exec = FileScanner.Job(bytes: Data(text.utf8), info: changed, files: [.xprotect])
        guard case .answered(let found) = scanner.submit(exec, answer: { _ in XCTFail("Queued.") }) else {
            return XCTFail("The close's result didn't answer the exec.")
        }
        XCTAssertEqual(found.rules, ["Main"])
        XCTAssertEqual(scanner.submit(scanJob((file.path, changed)), answer: { _ in }), .queued,
                       "A close's lookup keeps the change time.")
    }

    /// A close that writes the script again with its old size and modification time (touch -r) forgets the old
    /// answer for execs, so an exec of what it wrote gets that close's result.
    func testARewriteForgetsTheOldAnswer() throws {
        let scanner = try makeScanner()
        scanner.acquire()
        defer { scanner.release() }
        let file = try scannedFile("#!/bin/sh\nmain-marker", name: "tool")
        XCTAssertEqual(scan(scanJob(file), with: scanner)?.rules, ["Main"])
        Thread.sleep(forTimeInterval: 0.01)
        let rewrite = "#!/bin/sh\nxxxx-marker"
        try Data(rewrite.utf8).write(to: URL(fileURLWithPath: file.path))
        var times = [timespec(tv_sec: 0, tv_nsec: Int(UTIME_OMIT)), file.info.st_mtimespec]
        XCTAssertEqual(utimensat(AT_FDCWD, file.path, &times, 0), 0)
        var rewritten = stat()
        XCTAssertEqual(stat(file.path, &rewritten), 0)
        XCTAssertEqual(FileScanVersion(rewritten).content, FileScanVersion(file.info).content)
        XCTAssertEqual(scan(scanJob((file.path, rewritten)), with: scanner)?.rules, [])
        let exec = FileScanner.Job(bytes: Data(rewrite.utf8), info: rewritten, files: [.xprotect])
        XCTAssertEqual(scan(exec, with: scanner)?.rules, [], "The rewrite's own result")
    }

    /// The memory forgets a content's answer once a close names another version of it, even one never scanned, as a
    /// busy close isn't.
    func testTheMemoryForgetsAContentAnotherCloseRewrote() throws {
        let file = try scannedFile("main-marker")
        var memory = FileScanMemory(capacity: 8)
        let first = FileScanVersion(file.info)
        memory.remember(YaraScan(status: YaraScan.scanned, xprotectVersion: "5377"), files: [.xprotect], for: first)
        var chmodded = file.info
        chmodded.st_ctimespec.tv_sec += 1
        XCTAssertNotNil(memory.result(for: FileScanVersion(chmodded), covering: [.xprotect], anyChangeTime: true))
        XCTAssertNil(memory.result(for: FileScanVersion(chmodded), covering: [.xprotect]), "Not that version")
        memory.forgetContent(changedBy: FileScanVersion(chmodded))
        XCTAssertNil(memory.result(for: FileScanVersion(chmodded), covering: [.xprotect], anyChangeTime: true))
        XCTAssertNotNil(memory.result(for: first, covering: [.xprotect]), "A close of the first still has it.")
        memory.remember(.notScanned(YaraScan.unreadable), files: [.xprotect], for: first)
        XCTAssertNil(memory.result(for: first, covering: [], anyChangeTime: true),
                     "A result that doesn't describe the content never answers an exec.")
    }

    /// A script Endpoint Security names that the lane couldn't read is answered from memory alone, and is unreadable
    /// otherwise.
    func testAnUnreadScriptIsAnsweredFromMemory() throws {
        let scanner = try makeScanner()
        scanner.acquire()
        defer { scanner.release() }
        let file = try scannedFile("main-marker", name: "tool")
        let unread = FileScanner.Job(unread: FileScanVersion(file.info), files: [.xprotect])
        XCTAssertEqual(scanner.submit(unread, answer: { _ in XCTFail("Queued.") }),
                       .answered(.notScanned(YaraScan.unreadable)))
        XCTAssertEqual(scan(scanJob(file), with: scanner)?.rules, ["Main"])
        XCTAssertEqual(scan(unread, with: scanner)?.rules, ["Main"])
    }
    /// A JXA script's close asks for XProtect.yara, and its first line adds XPScripts.yr, so its result answers the
    /// osascript exec that asks for both. A shell script's result ran XProtect.yara alone and doesn't answer a
    /// request for both, which is scanned.
    func testAResultAnswersTheRuleFilesItRan() throws {
        let scanner = try makeScanner()
        scanner.acquire()
        defer { scanner.release() }
        let jxa = try scannedFile("#!/usr/bin/osascript -l JavaScript\nmain-marker script-marker", name: "jxa")
        XCTAssertEqual(scan(scanJob(jxa), with: scanner)?.rules, ["Main", "Script"])
        guard case .answered(let remembered) = scanner.submit(scanJob(jxa, files: [.xprotect, .scripts]),
                                                              answer: { _ in XCTFail("Queued.") }) else {
            return XCTFail("The JXA script's result didn't answer.")
        }
        XCTAssertEqual(remembered.rules, ["Main", "Script"])

        let shell = try scannedFile("#!/bin/sh\nmain-marker script-marker", name: "tool.sh")
        XCTAssertEqual(scan(scanJob(shell), with: scanner)?.rules, ["Main"])
        XCTAssertEqual(scan(scanJob(shell, files: [.xprotect, .scripts]), with: scanner)?.rules, ["Main", "Script"],
                       "XPScripts.yr didn't run on the shell script.")
        XCTAssertEqual(scan(scanJob(shell), with: scanner)?.rules, ["Main", "Script"],
                       "The result that ran more rule files answers a request for fewer.")
    }
}
