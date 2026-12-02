//
//  Message+YaraScan.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 11/25/26.
//

import Foundation
import EndpointSecurity


// MARK: - Scanning a written file
extension Message {
    /// Ask the scanner for the scan of a written file this event names (Security Extension context): a modified
    /// close's, or a rename's that moves a file scanned at its close. Only a file of a kind ``FileScanKind`` scans,
    /// whose type was read (``identifyFileType(of:in:)``, so call that first).
    ///
    /// The answer goes on the event when the scanner has it now: remembered, or why the file isn't scanned. When
    /// the scan is queued, the lane holds the event for it (``EventHold``). A rename only follows a close's scan,
    /// and starts none of its own: renaming a file changes nothing in it.
    ///
    /// - Parameters:
    ///   - message: The message. Only valid during the call.
    ///   - scanner: The scanner.
    /// - Returns: Where the answer will come, when the scan is queued.
    mutating func requestYaraScan(of message: UnsafePointer<es_message_t>,
                                  from scanner: FileScanner) -> FileScanTicket? {
        let ticket = FileScanTicket()
        let submission: FileScanner.Submission?
        switch event {
        case .close(let close) where close.modified:
            guard let files = FileScanKind.ruleFiles(fileType: close.file_type, machOType: close.mach_o_type,
                                                     path: close.target.path) else { return nil }
            let token = message.pointee.process.pointee.audit_token
            let job = FileScanner.Job(path: close.target.path, info: message.pointee.event.close.target.pointee.stat,
                                      reader: FileReader(uid: audit_token_to_euid(token),
                                                         gid: audit_token_to_egid(token)),
                                      files: files)
            submission = scanner.submit(job, answer: ticket.deliver)
        case .rename(let rename):
            guard FileScanKind.ruleFiles(fileType: rename.file_type, machOType: rename.mach_o_type,
                                         path: rename.destination_path) != nil else { return nil }
            let version = FileScanVersion(message.pointee.event.rename.source.pointee.stat)
            submission = scanner.follow(version, answer: ticket.deliver)
        default:
            return nil
        }
        switch submission {
        case .answered(let scan)?:
            setYaraScan(scan)
            return nil
        case .queued?:
            return ticket
        case nil:
            return nil
        }
    }

    /// Put a scan on a close or a rename.
    ///
    /// - Parameter scan: The scan, or `nil` for none.
    mutating func setYaraScan(_ scan: YaraScan?) {
        switch event {
        case .close(var close):
            close.yara_scan = scan
            event = .close(close)
        case .rename(var rename):
            rename.yara_scan = scan
            event = .rename(rename)
        default:
            return
        }
    }
}
