//
//  LaunchServicesReader.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 10/5/26.
//

import Foundation


// MARK: - Launch Services reader
/// Reads Launch Services' records of the apps it launched, using the private calls `lsappinfo(1)` uses.
/// ```c
/// LSASNRef        _LSASNCreateWithPid(CFAllocatorRef, pid_t);                              // no IPC
/// CFDictionaryRef _LSCopyApplicationInformation(LSSessionID, LSASNRef, CFArrayRef keys);  // -2: default session
/// ```
/// Session `-2` also returns the console user's apps to root, so this works from the Security Extension. Tested on
/// macOS 27. Each read takes 0.03-0.3 ms.
final class LaunchServicesReader: LaunchServicesReading {
    static let shared = LaunchServicesReader()
    
    /// LaunchServices' record of a process.
    ///
    /// - Parameter pid: The process's pid.
    /// - Returns: The record, or `nil` when there's none (yet, or any more), it has no `LSAuditToken`, or the calls
    ///   are missing.
    func record(forPID pid: pid_t) -> LaunchServicesRecord? {
        let keys = [Key.asn, Key.auditToken, Key.launched, Key.parentASN]
        guard let record = Self.information(SPI.asn(pid), keys: keys),
              let token = Self.token(record[Key.auditToken]) else { return nil }
        let parentASN = record[Key.parentASN]
        let parent = parentASN.flatMap { Self.information($0 as AnyObject, keys: [Key.auditToken, Key.executable]) }
        let parentToken = Self.token(parent?[Key.auditToken])
        return LaunchServicesRecord(token: token, launchedByLaunchServices: record[Key.launched] as? Bool ?? false,
                                    hasParentASN: parentASN != nil, parentToken: parentToken,
                                    parentPath: parent?[Key.executable] as? String,
                                    parentPID: parentToken == nil ? parentASN.flatMap { Self.pid(ofASN: $0 as AnyObject) }
                                        : nil,
                                    asn: record[Key.asn].flatMap { Self.number(ofASN: $0 as AnyObject) })
    }
    
    /// The pid a pid-type `LSASNRef` names. Launch Services writes one as `0x1-0x17365`: high part 1, and the pid,
    /// 95077, in the low part. Tested on macOS 13.6, 26.6.2 and 27.2.
    ///
    /// - Parameter asn: The `LSASNRef`.
    /// - Returns: The pid, or `nil` for another type of ASN, or without the call.
    static func pid(ofASN asn: AnyObject) -> pid_t? {
        guard let number = number(ofASN: asn), number >> 32 == SPI.pidASN else { return nil }
        let pid = pid_t(truncatingIfNeeded: number)
        return pid > 0 ? pid : nil
    }
    
    /// An `LSASNRef` as one number, its high part above its low part. Two references to one app give the same one.
    ///
    /// - Parameter asn: The `LSASNRef`.
    /// - Returns: The number, or `nil` for an empty one, or without the call.
    static func number(ofASN asn: AnyObject) -> UInt64? {
        guard let extract = SPI.extractParts else { return nil }
        var high: UInt32 = 0, low: UInt32 = 0
        extract(asn, &high, &low)
        let number = UInt64(high) << 32 | UInt64(low)
        return number == 0 ? nil : number
    }
    
    /// Read some keys of a record from Launch Services' default session.
    ///
    /// - Parameters:
    ///   - asn: The app's `LSASNRef`.
    ///   - keys: The keys to read.
    /// - Returns: The record's values for those keys, or `nil` without a record or the calls.
    private static func information(_ asn: AnyObject?, keys: [String]) -> [String: Any]? {
        guard let asn, let copyInformation = SPI.copyInformation else { return nil }
        return copyInformation(SPI.callerSession, asn, keys as CFArray)?.takeRetainedValue() as? [String: Any]
    }
    
    /// An `LSAuditToken` value.
    ///
    /// - Parameter value: The record's value: `audit_token_t`'s 32 bytes.
    /// - Returns: The token, or `nil` when the value isn't one.
    private static func token(_ value: Any?) -> AuditToken? {
        (value as? Data).flatMap(AuditToken.init(auditTokenData:))
    }
    
    /// The record's keys: LaunchServices' exported constants, or the values they have on macOS 27.
    enum Key {
        /// The app's `LSASNRef`.
        static let asn = SPI.string("_kLSASNKey") ?? "LSASN"
        /// The process that checked in.
        static let auditToken = SPI.string("_kLSAuditTokenKey") ?? "LSAuditToken"
        /// Did LaunchServices launch it?
        static let launched = SPI.string("_kLSLaunchedByLaunchServicesKey") ?? "LSLaunchedByLaunchServices"
        /// The launcher's `LSASNRef`.
        static let parentASN = SPI.string("_kLSParentASNKey") ?? "LSParentASN"
        /// An app's executable.
        static let executable = SPI.string("_kLSExecutablePathKey") ?? "CFBundleExecutablePath"
        /// The process's pid.
        static let pid = SPI.string("_kLSPIDKey") ?? "pid"
    }
    
    /// LaunchServices' private calls and constants, each looked up once.
    enum SPI {
        /// `_LSASNCreateWithPid`.
        typealias ASNWithPID = @convention(c) (CFAllocator?, pid_t) -> Unmanaged<AnyObject>?
        /// `_LSCopyApplicationInformation`.
        typealias CopyInformation = @convention(c) (Int32, AnyObject?, CFArray?) -> Unmanaged<CFDictionary>?
        /// `_LSASNExtractHighAndLowParts`.
        typealias ExtractParts = @convention(c) (AnyObject?, UnsafeMutablePointer<UInt32>?,
                                                 UnsafeMutablePointer<UInt32>?) -> Void
        
        /// `kLSDefaultSessionID`, Launch Services' default session
        static let callerSession: Int32 = -2
        /// CoreServices, which every app has loaded already.
        static let handle = dlopen("/System/Library/Frameworks/CoreServices.framework/CoreServices", RTLD_LAZY)
        /// `_LSASNCreateWithPid`, or `nil` when it isn't exported.
        static let asnWithPID = handle.flatMap { dlsym($0, "_LSASNCreateWithPid") }
            .map { unsafeBitCast($0, to: ASNWithPID.self) }
        /// `_LSCopyApplicationInformation`, or `nil` when it isn't exported.
        static let copyInformation = handle.flatMap { dlsym($0, "_LSCopyApplicationInformation") }
            .map { unsafeBitCast($0, to: CopyInformation.self) }
        /// `_LSASNExtractHighAndLowParts`, or `nil` when it isn't exported.
        static let extractParts = handle.flatMap { dlsym($0, "_LSASNExtractHighAndLowParts") }
            .map { unsafeBitCast($0, to: ExtractParts.self) }
        /// The high part of an ASN that names a process by its pid.
        static let pidASN: UInt32 = 1
        
        /// An app's `LSASNRef`, made from its pid without asking LaunchServices.
        ///
        /// - Parameter pid: The app's pid.
        /// - Returns: The reference, or `nil` without the call.
        static func asn(_ pid: pid_t) -> AnyObject? {
            asnWithPID?(kCFAllocatorDefault, pid)?.takeRetainedValue()
        }
        
        /// One of LaunchServices' exported string constants.
        ///
        /// - Parameter name: Its symbol.
        /// - Returns: Its value, or `nil` when it isn't exported.
        static func string(_ name: String) -> String? {
            guard let symbol = handle.flatMap({ dlsym($0, name) }) else { return nil }
            return symbol.load(as: Unmanaged<CFString>?.self)?.takeUnretainedValue() as String?
        }
    }
}
