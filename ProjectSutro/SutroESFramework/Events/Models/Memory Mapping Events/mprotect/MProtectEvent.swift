//
//  MProtectEvent.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 11/14/25.
//

import Foundation


/// The names of the bits an mprotect's `protection` has, from `<mach/vm_prot.h>`: read, write and execute, and
/// `VM_PROT_NONE` for 0 (`man mprotect`).
///
/// - Parameter protection: The protection.
/// - Returns: The names, in bit order.
func decodeProtectionFlags(_ protection: Int32) -> [String] {
    guard protection != VM_PROT_NONE else { return ["VM_PROT_NONE"] }
    let names: [(bit: Int32, name: String)] = [
        (VM_PROT_READ, "VM_PROT_READ"), (VM_PROT_WRITE, "VM_PROT_WRITE"), (VM_PROT_EXECUTE, "VM_PROT_EXECUTE"),
    ]
    return names.filter { protection & $0.bit != 0 }.map(\.name)
}

/// @brief Control protection of pages
/// A type for an event that indicates a change to protection of memory-mapped pages.
/// https://developer.apple.com/documentation/endpointsecurity/es_event_mprotect_t
public struct MProtectEvent: Codable, IdentityHashable {
    public var id: UUID = UUID.buffered()
    
    public var protection: Int32
    public var address, size: Int64
    
    /// @note Mac Monitor enrichment
    public var hex_address = ""
    public var kb_size: Int64 = 0
    public var flags: [String] = []
    
    init(from rawMessage: UnsafePointer<es_message_t>) {
        let event: es_event_mprotect_t = rawMessage.pointee.event.mprotect
        
        self.protection = event.protection
        /// `user_addr_t` and `user_size_t` are unsigned, kept by bit pattern: one of 2^63 or more has no `Int64`.
        self.address = Int64(bitPattern: event.address)
        self.size = Int64(bitPattern: event.size)
        
        enrich()
    }
}


// MARK: - Mac Monitor enrichment
extension MProtectEvent: ESEnrichable {
    /// Derive the address in hex, the size in KB, and the protection's flags.
    public mutating func enrich() {
        self.hex_address = ProcessHelpers.toHex(UInt64(bitPattern: address))
        self.kb_size = Int64(ProcessHelpers
            .sizeFromHexNormalized(size: Double(UInt64(bitPattern: size))))
        self.flags = decodeProtectionFlags(protection)
    }
}
