//
//  StreamSession+Answers.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation
import OSLog


// MARK: - Answers
extension StreamSession {
    /// An answer with the Security Extension's version.
    ///
    /// - Parameters:
    ///   - status: How the request went.
    ///   - problem: What went wrong.
    ///   - stream: The stream that started.
    ///   - summary: What the stream delivered and lost.
    ///   - report: What the Security Extension says of itself.
    ///   - update: How the look up of Mac Monitor's latest release went.
    /// - Returns: The answer.
    func answer(_ status: StreamReply.Status, problem: String? = nil, stream: StreamStarted? = nil,
                summary: StreamSummary? = nil, report: SensorReport? = nil,
                update: UpdateCheck? = nil) -> StreamReply {
        StreamReply(status: status, problem: problem, sensorVersion: service.sensorVersion, stream: stream,
                    summary: summary, report: report, update: update)
    }
    
    /// The answer for a capture session that couldn't start.
    ///
    /// - Parameter error: What the capture session threw.
    /// - Returns: The answer.
    func startFailure(_ error: Error) -> StreamReply {
        StreamService.logger.error("""
            \(self.label, privacy: .public): Endpoint Security refused the stream: \
            \(String(describing: error), privacy: .public)
            """)
        if error as? CaptureStartError == .lineageRefused {
            return answer(.failed, problem: """
                The stream follows a process tree, which needs the Security Extension's process tracker, and \
                Endpoint Security refused it.
                """)
        }
        switch (error as? CaptureStartError)?.clientResult {
        case .tooManyClients?:
            return answer(.clientLimit, problem: """
                Endpoint Security has too many clients. Stop another stream or Endpoint Security tool, then try again.
                """)
        case .notPermitted?:
            return answer(.notPermitted, problem: """
                The Security Extension doesn't have Full Disk Access. Allow it in System Settings > Privacy & \
                Security > Full Disk Access.
                """)
        default:
            return answer(.failed, problem: "Endpoint Security refused the stream (\(error)).")
        }
    }
}
