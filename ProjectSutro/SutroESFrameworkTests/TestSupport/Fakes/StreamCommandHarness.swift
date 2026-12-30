//
//  StreamCommandHarness.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 10/5/26.
//

import XCTest
import os
@testable import SutroESFramework


// MARK: - Output
/// Standard output in a test: keeps what's written, or fails the way a test says.
final class BufferOutput: StreamOutput {
    /// What's written, and the failure to throw.
    private struct State {
        var data = Data()
        var failure: StreamOutputError?
    }
    
    private let state = OSAllocatedUnfairLock(uncheckedState: State())
    
    /// Everything written so far.
    var data: Data {
        state.withLockUnchecked { $0.data }
    }
    
    /// Everything written so far, as text.
    var text: String {
        String(decoding: data, as: UTF8.self)
    }
    
    /// The lines written so far.
    var lines: [String] {
        text.split(separator: "\n").map(String.init)
    }
    
    /// Fail every write from now on.
    ///
    /// - Parameter failure: The error.
    func fail(with failure: StreamOutputError) {
        state.withLockUnchecked { $0.failure = failure }
    }
    
    /// Keep the bytes, or throw the failure.
    ///
    /// - Parameter data: The bytes.
    /// - Throws: The failure set with ``fail(with:)``.
    func write(_ data: Data) throws {
        try state.withLockUnchecked { state in
            if let failure = state.failure { throw failure }
            state.data.append(data)
        }
    }
}


// MARK: - Diagnostics
/// Standard error in a test: keeps each line.
typealias DiagnosticLines = Recorded<String>


// MARK: - A command against the in-process extension
/// `macmonitor stream` in a test: a ``StreamCommand`` connected to a ``StreamHarness``, writing to a buffer.
final class StreamCommandRun {
    let command: StreamCommand
    let output: BufferOutput
    let diagnostics: DiagnosticLines
    private let outcomes = Recorded<StreamCommand.Outcome>()
    
    /// - Parameters:
    ///   - harness: The in-process Security Extension, or `nil` to connect only to `endpoint`.
    ///   - endpoint: Where to connect instead of `harness`, such as a ``LegacyStreamHarness`` relaying to it.
    ///   - formatter: How events become output.
    ///   - scope: Which events are the pipeline's own.
    ///   - toolVersion: `macmonitor`'s version.
    ///   - isChatty: Is standard error a terminal?
    ///   - requirement: The code signing requirement `macmonitor` pins on the Security Extension, if any.
    ///   - filter: Which events are written.
    ///   - limit: The most events to write (`--count`), if any.
    ///   - indicatorTimeout: How long `--indicator`'s check waits for the Mac's indicators.
    ///   - startTimeout: How long to wait for the answer to the start request.
    ///   - stopTimeout: How long a stop from outside the stream, such as a signal's, waits for the answer.
    ///   - onDiagnostic: Called with each line of standard error before it's kept, on the command's queue, which a
    ///     test can hold there.
    init(harness: StreamHarness?, endpoint: NSXPCListenerEndpoint? = nil, formatter: StreamPipeline.Formatter,
         scope: PipelineScope, toolVersion: String = "3.0.0 (1)", isChatty: Bool = true, requirement: String? = nil,
         filter: StreamFilter = StreamFilter(), limit: Int? = nil,
         indicatorTimeout: DispatchTimeInterval = .seconds(10), startTimeout: DispatchTimeInterval = .seconds(10),
         stopTimeout: DispatchTimeInterval = .seconds(2), onDiagnostic: ((String) -> Void)? = nil) {
        guard let endpoint = endpoint ?? harness?.endpoint else { preconditionFailure("Nowhere to connect.") }
        let client = StreamClient(connection: NSXPCConnection(listenerEndpoint: endpoint), requirement: requirement)
        let pipeline = StreamPipeline(formatter: formatter, scope: scope, forTerminal: false, filter: filter,
                                      limit: limit)
        let (output, diagnostics) = (BufferOutput(), DiagnosticLines())
        self.output = output
        self.diagnostics = diagnostics
        command = StreamCommand(client: client, pipeline: pipeline, output: output, toolVersion: toolVersion,
                                isChatty: isChatty, diagnose: { onDiagnostic?($0); diagnostics.append($0) },
                                indicatorTimeout: indicatorTimeout,
                                startTimeout: startTimeout, stopTimeout: stopTimeout)
    }
    
    /// Every outcome reported, which should only ever be one.
    var reported: [StreamCommand.Outcome] {
        outcomes.all
    }
    
    /// Start the stream.
    ///
    /// - Parameter invocation: The stream asked for.
    func start(_ invocation: StreamInvocation = StreamInvocation()) {
        command.run(invocation, completion: outcomes.append)
    }
}
