//
//  FileDescriptor.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 3/31/25.
//

import Foundation

public struct FileDescriptor: Codable, Hashable {
    public var fdtype, fd: Int
    public var type = ""
    public var pipe: FDPipe?
    
    public init(from fd: es_fd_t) {
        self.fdtype = Int(fd.fdtype)
        self.fd = Int(fd.fd)
        
        if Int32(fd.fdtype) == PROX_FDTYPE_PIPE {
            self.pipe = FDPipe(from: fd)
        }
        enrich()
    }
}


// MARK: - Mac Monitor enrichment
extension FileDescriptor: ESEnrichable {
    /// `PROX_FDTYPE_*`: what the descriptor refers to.
    private static let typeNames = ConstantNames([
        PROX_FDTYPE_PIPE: "PROX_FDTYPE_PIPE",
        PROX_FDTYPE_SOCKET: "PROX_FDTYPE_SOCKET",
        PROX_FDTYPE_PSEM: "PROX_FDTYPE_PSEM",
        PROX_FDTYPE_PSHM: "PROX_FDTYPE_PSHM",
        PROX_FDTYPE_ATALK: "PROX_FDTYPE_ATALK",
        PROX_FDTYPE_NEXUS: "PROX_FDTYPE_NEXUS",
        PROX_FDTYPE_VNODE: "PROX_FDTYPE_VNODE",
        PROX_FDTYPE_KQUEUE: "PROX_FDTYPE_KQUEUE",
        PROX_FDTYPE_CHANNEL: "PROX_FDTYPE_CHANNEL",
        PROX_FDTYPE_FSEVENTS: "PROX_FDTYPE_FSEVENTS",
        PROX_FDTYPE_NETPOLICY: "PROX_FDTYPE_NETPOLICY",
    ])
    
    /// Derive the descriptor type's name.
    public mutating func enrich() {
        type = Self.typeNames.name(of: Int(Int32(truncatingIfNeeded: fdtype)))
    }
}


// MARK: - Groups
/// An exec's descriptors of one type, or of one pipe, as Event Facts lists them on a line.
public struct FileDescriptorGroup: Identifiable, Equatable {
    /// The type without `PROX_FDTYPE_`: `VNODE`, `PIPE`.
    public let type: String
    /// A pipe's ID, a `uint64_t`. `nil` for a type that isn't a pipe.
    public let pipeID: UInt64?
    /// The descriptors' numbers, in the order the exec listed them.
    public internal(set) var descriptors: [Int]

    public var id: String { "\(type) \(pipeID.map(String.init) ?? "")" }

    /// The numbers joined by ", ", each of 0, 1 and 2 followed by its stream's name: `0 stdin, 1 stdout, 8`.
    public var descriptorList: String {
        descriptors.map { number in
            FileDescriptor.standardStreams[number].map { "\(number) \($0)" } ?? "\(number)"
        }.joined(separator: ", ")
    }
}

extension FileDescriptor {
    /// The names of the three descriptors a process starts with, by number.
    public static let standardStreams = [0: "stdin", 1: "stdout", 2: "stderr"]

    /// An exec's descriptors grouped for Event Facts: one group for each type, and one for each pipe, so that the
    /// descriptors of the same pipe share a line. Groups keep the order their first descriptor was listed in.
    ///
    /// - Parameter fds: The descriptors, in order.
    /// - Returns: The groups.
    public static func groups(_ fds: [FileDescriptor]) -> [FileDescriptorGroup] {
        var groups: [FileDescriptorGroup] = []
        var indexOfGroup: [String: Int] = [:]
        for descriptor in fds {
            /// The ID is a `uint64_t`, kept by bit pattern.
            let group = FileDescriptorGroup(type: descriptor.type.droppingPrefix("PROX_FDTYPE_"),
                                            pipeID: (descriptor.pipe?.pipe_id).map { UInt64(bitPattern: $0) },
                                            descriptors: [descriptor.fd])
            if let index = indexOfGroup[group.id] {
                groups[index].descriptors.append(descriptor.fd)
            } else {
                indexOfGroup[group.id] = groups.count
                groups.append(group)
            }
        }
        return groups
    }
}
