//
//  SensorServiceScanningTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 11/25/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Settings turning scanning on and off
/// Pins scanning written files as Settings > General turns it on and off over real NSXPC connections: it travels as
/// ``YaraScan/subscriptionName`` beside the subscriptions, only the owner of the event stream changes it, and it
/// outlives a capture session, as subscriptions do.
final class SensorServiceScanningTests: XCTestCase {
    /// A service on fake clients, with saved sets in fresh directories.
    private func makeHarness() throws -> SensorServiceHarness {
        let suite = "SensorServiceScanningTests-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        addTeardownBlock { defaults.removePersistentDomain(forName: suite) }
        return SensorServiceHarness(savedMutes: SavedMuteSet(testing: try makeMuteStore()),
                                    savedIndicators: try makeSavedIndicatorSet(),
                                    commandLineAccess: CommandLineAccessStore(defaults: defaults))
    }

    /// Whether a connection reads scanning as on.
    private func scans(_ connection: NSXPCConnection) -> Bool? {
        connection.sensor { $0.eventSubscriptions(reply: $1) }?.contains(YaraScan.subscriptionName)
    }

    /// Set scanning on or off from a connection.
    private func setScanning(_ connection: NSXPCConnection, _ enabled: Bool) -> Bool? {
        connection.sensor { $0.setSubscription(YaraScan.subscriptionName, enabled: enabled, reply: $1) }
    }

    /// Scanning starts off. The owner turns it on and off, a second Mac Monitor can't, and anyone can read it.
    func testTheOwnerTurnsScanningOnAndOff() throws {
        let harness = try makeHarness()
        let (first, second) = (harness.connect(), harness.connect())
        defer { [first, second].forEach { $0.invalidate() } }
        XCTAssertEqual(first.handshake(recording: false), .success)
        XCTAssertEqual(second.handshake(), .streamOwned)
        XCTAssertEqual(scans(first), false)
        XCTAssertEqual(setScanning(second, true), false)
        XCTAssertEqual(scans(first), false)
        XCTAssertEqual(setScanning(first, true), true)
        XCTAssertEqual(scans(second), true)
        XCTAssertEqual(setScanning(first, false), true)
        XCTAssertEqual(scans(first), false)
    }

    /// Scanning outlives a capture session: an owner that comes back gets a session that scans.
    func testScanningOutlivesASession() throws {
        let harness = try makeHarness()
        let first = harness.connect()
        XCTAssertEqual(first.handshake(recording: false), .success)
        XCTAssertEqual(setScanning(first, true), true)
        first.invalidate()
        XCTAssertTrue(waitUntil { harness.owner == nil })
        let again = harness.connect()
        defer { again.invalidate() }
        XCTAssertEqual(again.handshake(recording: false), .success)
        XCTAssertEqual(scans(again), true)
    }
}
