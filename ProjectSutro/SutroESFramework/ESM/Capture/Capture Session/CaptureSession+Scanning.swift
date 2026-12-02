//
//  CaptureSession+Scanning.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 11/25/26.
//

import Foundation
import EndpointSecurity


// MARK: - Scanning
extension CaptureSession {
    /// Scan written files from the next close on, or stop. A session made without a scanner can't scan.
    ///
    /// - Parameter scans: Whether to scan.
    /// - Returns: `false` when the session has no scanner, or has stopped.
    @discardableResult
    public func setScansWrittenFiles(_ scans: Bool) -> Bool {
        guard scanner != nil, !isStopped else { return false }
        scansWrittenFiles = scans
        lanes.forEach { $0.setScansWrittenFiles(scans) }
        updateScanning()
        Self.logger.log("""
            \(self.label, privacy: .public): scanning written files \(scans ? "on" : "off", privacy: .public).
            """)
        return true
    }

    /// Acquire the scanner while the session subscribes to closes and hasn't stopped, and release it otherwise, so
    /// Apple's rules are loaded only while there are closes to scan.
    func updateScanning() {
        guard let scanner else { return }
        let wanted = scansWrittenFiles && !isStopped && subscribedEvents.contains(ES_EVENT_TYPE_NOTIFY_CLOSE)
        guard wanted != isScanning else { return }
        isScanning = wanted
        if wanted { scanner.acquire() } else { scanner.release() }
    }
}
