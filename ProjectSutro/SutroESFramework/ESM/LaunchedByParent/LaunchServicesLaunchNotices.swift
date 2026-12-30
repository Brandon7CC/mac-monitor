//
//  LaunchServicesLaunchNotices.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation
import OSLog


// MARK: - Launch notices
/// One of Launch Services' app launch notices: the app, and the process that launched it, as its pid-type ASN names
/// it (`LSParentASN`).
struct LaunchNotice: Equatable, Sendable {
    /// The app's pid.
    let app: pid_t
    /// The launcher's pid.
    let launcher: pid_t
    /// The app's own `LSASN`, which its record has too. `nil` when the notice has none.
    var asn: UInt64? = nil
}

/// Delivers Launch Services' app launch notices.
protocol LaunchNoticeSource: AnyObject {
    /// Start delivering notices. Does nothing once started.
    ///
    /// - Parameter handler: Called with each notice, on a serial queue of the source's own.
    /// - Returns: Whether it started now.
    func start(_ handler: @escaping (LaunchNotice) -> Void) -> Bool

    /// Stop delivering notices. A notice already being delivered may still arrive.
    func stop()
}


// MARK: - Launch Services' PostLaunch notice
/// Hears `kLSNotifyApplicationPostLaunch`, which Launch Services posts once an app it launched has started, using
/// the private calls `lsappinfo listen` uses.
/// ```c
/// void *_LSScheduleNotificationOnQueueWithBlock(LSSessionID, CFTypeRef restrictTo, dispatch_queue_t, block)
/// OSStatus _LSModifyNotification(void *id, UInt32 addCount, const UInt32 *add, UInt32 removeCount,
///                                const UInt32 *remove, CFArrayRef, CFArrayRef)
/// OSStatus _LSUnscheduleNotificationFunction(void *id)
/// ```
/// Measured on macOS 13.6, 26.6.2 and 27.2:
/// - PostLaunch arrives about 2 to 10 ms after the app's exec.
/// - Its `LSParentASN` is a pid-type ASN naming the launcher: `open(1)`, Dock or Finder. `open` may have exited.
/// - A root system daemon receives it with session -2, the default session.
///
/// On macOS 26 and 27 this is the one place an app `open` launched names it. Without any of the calls it doesn't
/// start, and says so once in the log.
///
/// **Threading:** start and stop it from one thread at a time. Notices arrive on a serial queue of its own, with no
/// run loop.
final class LaunchServicesLaunchNotices: LaunchNoticeSource, @unchecked Sendable {
    private let queue = DispatchQueue(label: "com.swiftlydetecting.sutro.launch-notices", qos: .utility)
    /// The subscription, while it runs.
    private var notificationID: UnsafeMutableRawPointer?
    private static let logger = Logger(subsystem: "com.swiftlydetecting.agent", category: "lineage")

    deinit {
        stop()
    }

    /// Subscribe to PostLaunch.
    ///
    /// - Parameter handler: Called with each notice that names an app, on the source's queue.
    /// - Returns: Whether it started now. `false` once started, without the calls, or when Launch Services refuses.
    func start(_ handler: @escaping (LaunchNotice) -> Void) -> Bool {
        guard notificationID == nil, let calls = Calls.found else { return false }
        let block: Calls.Block = { code, _, data, _, _, _ in
            guard code == Calls.postLaunch, let notice = Self.notice(data?.takeUnretainedValue()) else { return }
            handler(notice)
        }
        guard let id = calls.schedule(LaunchServicesReader.SPI.callerSession, nil, queue, block) else {
            Self.logger.error("Launch Services refused its launch notices.")
            return false
        }
        var code = Calls.postLaunch
        let status = calls.modify(id, 1, &code, 0, nil, nil, nil)
        guard status == noErr else {
            _ = calls.unschedule(id)
            Self.logger.error("Launch Services refused its PostLaunch notice: \(status, privacy: .public).")
            return false
        }
        notificationID = id
        return true
    }

    /// Unsubscribe.
    func stop() {
        guard let id = notificationID, let calls = Calls.found else { return }
        _ = calls.unschedule(id)
        notificationID = nil
    }

    /// Read a PostLaunch notice's dictionary. It reads three keys and makes no call to Launch Services.
    ///
    /// - Parameter data: The dictionary.
    /// - Returns: The notice, or `nil` without the app's pid or a launcher's pid-type ASN.
    static func notice(_ data: CFTypeRef?) -> LaunchNotice? {
        guard let info = data as? NSDictionary,
              let app = (info[LaunchServicesReader.Key.pid] as? NSNumber)?.int32Value,
              let parent = info[LaunchServicesReader.Key.parentASN],
              let launcher = LaunchServicesReader.pid(ofASN: parent as AnyObject) else { return nil }
        let asn = info[LaunchServicesReader.Key.asn].flatMap { LaunchServicesReader.number(ofASN: $0 as AnyObject) }
        return LaunchNotice(app: app, launcher: launcher, asn: asn)
    }

    /// Launch Services' private calls, each looked up once.
    private struct Calls {
        /// `LSNotificationBlock`: code, time, data, affected ASN, session, notification.
        typealias Block = @convention(block) (UInt32, CFAbsoluteTime, Unmanaged<CFTypeRef>?, Unmanaged<CFTypeRef>?,
                                              Int32, UnsafeMutableRawPointer?) -> Void
        /// `_LSScheduleNotificationOnQueueWithBlock`.
        typealias Schedule = @convention(c) (Int32, CFTypeRef?, DispatchQueue, Block) -> UnsafeMutableRawPointer?
        /// `_LSModifyNotification`.
        typealias Modify = @convention(c) (UnsafeMutableRawPointer, UInt32, UnsafePointer<UInt32>?, UInt32,
                                           UnsafePointer<UInt32>?, CFArray?, CFArray?) -> OSStatus
        /// `_LSUnscheduleNotificationFunction`.
        typealias Unschedule = @convention(c) (UnsafeMutableRawPointer) -> OSStatus

        /// `kLSNotifyApplicationPostLaunch`.
        static let postLaunch: UInt32 = 0x10C
        /// The calls, or `nil` when any is missing.
        static let found = Calls()

        let schedule: Schedule
        let modify: Modify
        let unschedule: Unschedule

        /// Look up every call. Logs once when one is missing.
        private init?() {
            guard let schedule = Self.symbol("_LSScheduleNotificationOnQueueWithBlock", as: Schedule.self),
                  let modify = Self.symbol("_LSModifyNotification", as: Modify.self),
                  let unschedule = Self.symbol("_LSUnscheduleNotificationFunction", as: Unschedule.self),
                  LaunchServicesReader.SPI.extractParts != nil else {
                LaunchServicesLaunchNotices.logger.error("No Launch Services launch notices: a call is missing.")
                return nil
            }
            (self.schedule, self.modify, self.unschedule) = (schedule, modify, unschedule)
        }

        /// One of Launch Services' exported functions.
        ///
        /// - Parameters:
        ///   - name: Its symbol.
        ///   - type: Its `@convention(c)` type.
        /// - Returns: The function, or `nil` when it isn't exported.
        private static func symbol<T>(_ name: String, as type: T.Type) -> T? {
            LaunchServicesReader.SPI.handle.flatMap { dlsym($0, name) }.map { unsafeBitCast($0, to: type) }
        }
    }
}
