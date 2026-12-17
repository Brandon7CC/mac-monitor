//
//  StreamOutput.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - Output
/// Where `macmonitor` writes events: standard output in the tool, a buffer in the tests.
public protocol StreamOutput: AnyObject {
    /// Write all of `data`, however long that takes.
    ///
    /// - Parameter data: The bytes.
    /// - Throws: ``StreamOutputError``.
    func write(_ data: Data) throws
}


extension StreamOutput {
    /// Write all of `data` for a command that writes its answer and exits: a closed pipe (`| head`) is a success.
    ///
    /// - Parameter data: The bytes.
    /// - Returns: Success, or ``CommandLineFailure/output(_:)`` for any other write error: exit 74.
    public func writeResult(_ data: Data) -> Result<Void, CommandLineFailure> {
        do {
            try write(data)
        } catch StreamOutputError.closed {
            /// The reader has what it wanted.
        } catch StreamOutputError.failed(let code) {
            return .failure(.output(code))
        } catch {
            return .failure(.output(EIO))
        }
        return .success(())
    }
}


/// Why output couldn't be written.
public enum StreamOutputError: Error, Equatable {
    /// The reader went away (`EPIPE`), as `| head` does once it has its lines: not a failure.
    case closed
    /// Another write error, by `errno`.
    case failed(Int32)
}
