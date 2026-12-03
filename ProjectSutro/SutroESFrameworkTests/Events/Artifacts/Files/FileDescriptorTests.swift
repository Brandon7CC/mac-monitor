//
//  FileDescriptorTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 11/27/26.
//

import XCTest
import EndpointSecurity
@testable import SutroESFramework


// MARK: - File descriptor groups
/// Pins how Event Facts groups an exec's file descriptors: one group for each type and one for each pipe, with the
/// names of the standard streams beside 0, 1 and 2.
final class FileDescriptorTests: XCTestCase {
    /// A descriptor as Endpoint Security gives one.
    ///
    /// - Parameters:
    ///   - number: The descriptor's number.
    ///   - type: Its `PROX_FDTYPE_*`.
    ///   - pipe: A pipe's ID.
    /// - Returns: The descriptor.
    private static func descriptor(_ number: Int32, _ type: Int32 = PROX_FDTYPE_PIPE,
                                   pipe: UInt64 = 0) -> FileDescriptor {
        var fd = es_fd_t()
        fd.fd = number
        fd.fdtype = UInt32(type)
        fd.pipe.pipe_id = pipe
        return FileDescriptor(from: fd)
    }

    /// A group's type, pipe ID and descriptor list, for comparing.
    ///
    /// - Parameter fds: The descriptors, in order.
    /// - Returns: One line for each group.
    private static func lines(_ fds: [FileDescriptor]) -> [String] {
        FileDescriptor.groups(fds).map { group in
            [group.type, group.pipeID.map(String.init) ?? "-", group.descriptorList].joined(separator: " | ")
        }
    }

    /// Descriptors of one type share a group, each pipe has its own, and groups keep the order of their first
    /// descriptor.
    func testGroupsByTypeAndPipe() {
        let fds = [Self.descriptor(0, PROX_FDTYPE_VNODE), Self.descriptor(1, PROX_FDTYPE_VNODE),
                   Self.descriptor(2, PROX_FDTYPE_VNODE), Self.descriptor(4, pipe: 50), Self.descriptor(5, pipe: 50),
                   Self.descriptor(6, pipe: 52), Self.descriptor(8, PROX_FDTYPE_VNODE), Self.descriptor(7, pipe: 52)]
        XCTAssertEqual(Self.lines(fds), ["VNODE | - | 0 stdin, 1 stdout, 2 stderr, 8", "PIPE | 50 | 4, 5",
                                         "PIPE | 52 | 6, 7"])
    }

    /// The standard streams are named in whichever group they fall, and no other descriptor is.
    func testStandardStreamsAreNamed() {
        let fds = [Self.descriptor(0, pipe: 7), Self.descriptor(1, PROX_FDTYPE_SOCKET), Self.descriptor(2, pipe: 7),
                   Self.descriptor(3, PROX_FDTYPE_SOCKET)]
        XCTAssertEqual(Self.lines(fds), ["PIPE | 7 | 0 stdin, 2 stderr", "SOCKET | - | 1 stdout, 3"])
    }

    /// A type Mac Monitor doesn't name keeps its unknown name, and a pipe with an ID of 0 is still a pipe's group.
    func testOtherTypes() {
        let fds = [Self.descriptor(3, PROX_FDTYPE_KQUEUE), Self.descriptor(5, 99), Self.descriptor(6, pipe: 0)]
        XCTAssertEqual(Self.lines(fds), ["KQUEUE | - | 3", "UNKNOWN | - | 5", "PIPE | 0 | 6"])
    }

    /// A pipe's ID is a `uint64_t`, shown unsigned past `Int64.max`.
    func testALargePipeID() {
        XCTAssertEqual(Self.lines([Self.descriptor(2, pipe: .max)]), ["PIPE | 18446744073709551615 | 2 stderr"])
    }

    /// No descriptors make no groups.
    func testNoDescriptors() {
        XCTAssertEqual(FileDescriptor.groups([]), [])
    }

    /// A stored exec's descriptors group as they were captured.
    func testStoredExec() throws {
        let exec = try importRecord(try esloggerExec(parent: (1, 1)))
        let lines = withStoredEvent(exec) { message in
            message.event.exec?.fds = [Self.descriptor(0, pipe: 7), Self.descriptor(1, pipe: 7)]
            return Self.lines(message.event.exec?.fds ?? [])
        }
        XCTAssertEqual(lines, ["PIPE | 7 | 0 stdin, 1 stdout"])
    }
}
