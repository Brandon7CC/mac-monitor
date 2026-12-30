//
//  LaunchedByParentUpgrader.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 10/5/26.
//

import Foundation


// MARK: - Launched-by parent upgrader
/// Asks Launch Services who launched an app.
///
/// Launch Services has an app's record 2.5 to 10 ms after its exec, so we read it at each of ``delays``. A launch
/// notice that has arrived by the time the record is read is used too. None is ever waited for.
final class LaunchedByParentUpgrader {
    static let defaultDelays: [TimeInterval] = [0, 0.05, 0.25]

    let reader: LaunchServicesReading
    /// Seconds after the lookup starts
    let delays: [TimeInterval]
    /// Keeps the launch notices, and the programs of launchers known by pid
    private let lineage: ProcessLineage?
    /// Used when the record has no path
    private let path: (Int32, AuditToken?) -> String?
    let queue = DispatchQueue(label: "com.swiftlydetecting.agent.launchedByParentUpgrader", qos: .utility)

    /// - Parameters:
    ///   - reader: Reads Launch Services' records.
    ///   - delays: When to read, in seconds. At least one.
    ///   - lineage: The session's lineage table. `nil` uses no notice, and names a launcher known by its pid with that
    ///     alone.
    ///   - path: Finds a launcher's executable by pid.
    init(reader: LaunchServicesReading, delays: [TimeInterval] = LaunchedByParentUpgrader.defaultDelays,
         lineage: ProcessLineage? = nil, path: @escaping (Int32, AuditToken?) -> String? = ProcessPath.live) {
        precondition(!delays.isEmpty, "A lookup reads at least once")
        self.reader = reader
        self.delays = delays
        self.lineage = lineage
        self.path = path
    }

    /// Look up who launched an exec's target.
    ///
    /// - Parameters:
    ///   - answer: The exec's current launched-by parent.
    ///   - target: The exec target's audit token.
    ///   - time: The exec's time, on Endpoint Security's clock (`mach_time`).
    ///   - completion: Called once on ``queue`` with the better answer, or `nil`.
    func lookUp(_ answer: LaunchedByParent, of target: AuditToken, at time: UInt64 = .max,
                completion: @escaping (LaunchedByParent?) -> Void) {
        read(answer, of: target, at: time, attempt: 0, startedAt: .now(), completion: completion)
    }

    /// Read the record after this attempt's delay, then finish or retry.
    ///
    /// - Parameters:
    ///   - answer: The exec's current launched-by parent.
    ///   - target: The exec target's audit token.
    ///   - time: The exec's time.
    ///   - attempt: Which delay to use.
    ///   - start: When the lookup started.
    ///   - completion: Gets the better answer, or `nil`.
    private func read(_ answer: LaunchedByParent, of target: AuditToken, at time: UInt64, attempt: Int,
                      startedAt start: DispatchTime, completion: @escaping (LaunchedByParent?) -> Void) {
        queue.asyncAfter(deadline: start + delays[attempt]) { [self] in
            guard let record = reader.record(forPID: target.pid) else {
                guard attempt + 1 < delays.count else { return completion(nil) }
                return read(answer, of: target, at: time, attempt: attempt + 1, startedAt: start,
                            completion: completion)
            }
            // The record doesn't change once it exists. The notice is looked up after the read, to give it the longest.
            let noticed = record.asn.flatMap { lineage?.launcher(ofLaunch: $0) }
            completion(answer.upgraded(with: record, for: target, noticed: noticed,
                                       program: { lineage?.launcherProgram(of: $0, before: time) }, path: path))
        }
    }
}
