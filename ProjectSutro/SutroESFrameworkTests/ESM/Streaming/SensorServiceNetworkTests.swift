//
//  SensorServiceNetworkTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 11/25/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Settings recording network flows
/// Pins Settings > General's two network switches over real NSXPC connections: Record network flows subscribes the
/// two flow events by name, Record URL paths travels as ``NetworkFlowEvent/urlPathsSubscriptionName`` and is on until
/// turned off, both outlive a capture session as subscriptions do, and a Mac whose network statistics can't be read
/// refuses the flows.
final class SensorServiceNetworkTests: XCTestCase {
    private let flows = FlowClientHarness()
    private let agent = RecordingAgent()

    /// A service on fake clients reading flows from a client, with saved sets in fresh directories.
    ///
    /// - Parameter flows: The client: the test's unless given.
    /// - Returns: The harness.
    /// - Throws: If a saved set can't be made.
    private func makeHarness(flows: FlowClientHarness? = nil) throws -> SensorServiceHarness {
        let suite = "SensorServiceNetworkTests-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        addTeardownBlock { defaults.removePersistentDomain(forName: suite) }
        return SensorServiceHarness(savedMutes: SavedMuteSet(testing: try makeMuteStore()),
                                    savedIndicators: try makeSavedIndicatorSet(),
                                    commandLineAccess: CommandLineAccessStore(defaults: defaults),
                                    flows: (flows ?? self.flows).client)
    }

    /// What a connection reads as subscribed.
    ///
    /// - Parameter connection: The connection.
    /// - Returns: The names, or `nil` without an answer.
    private func subscriptions(_ connection: NSXPCConnection) -> [String]? {
        connection.sensor { $0.eventSubscriptions(reply: $1) }
    }

    /// Turn a subscription on or off from a connection.
    ///
    /// - Parameters:
    ///   - connection: The connection.
    ///   - name: The subscription.
    ///   - enabled: On or off.
    /// - Returns: The reply.
    private func set(_ connection: NSXPCConnection, _ name: String, _ enabled: Bool) -> Bool? {
        connection.sensor { $0.setSubscription(name, enabled: enabled, reply: $1) }
    }

    /// The flows the agent received, as `Message`s.
    ///
    /// - Returns: The flows, in order.
    private func receivedFlows() -> [Message] {
        agent.received.compactMap { try? JSONDecoder().decode(Message.self, from: Data($0.utf8)) }
            .filter(\.event.isNetworkFlow)
    }

    /// Record network flows subscribes the two events by name, which opens the client's socket, and their flows
    /// reach Mac Monitor. Turning it off closes the socket.
    func testRecordNetworkFlows() throws {
        let harness = try makeHarness()
        let connection = harness.connect(agent: agent)
        defer { connection.invalidate() }
        XCTAssertEqual(connection.handshake(), .success)
        XCTAssertNil(flows.socket, "Off by default")
        XCTAssertEqual(set(connection, "new_flow", true), true)
        XCTAssertEqual(set(connection, "flow_closed", true), true)
        let names = try XCTUnwrap(subscriptions(connection))
        XCTAssertTrue(names.contains("new_flow") && names.contains("flow_closed"))
        XCTAssertTrue(flows.play())
        XCTAssertTrue(waitUntil { self.receivedFlows().count == 2 })
        XCTAssertEqual(receivedFlows().map(\.es_event_type), ["new_flow", "flow_closed"])
        XCTAssertEqual(set(connection, "new_flow", false), true)
        XCTAssertEqual(set(connection, "flow_closed", false), true)
        XCTAssertNil(flows.socket)
    }

    /// Record URL paths is on until turned off. Off, a flow's URL ends at its host. It outlives a capture session,
    /// as subscriptions do, and a Security Extension that restarts has it on again.
    func testRecordURLPaths() throws {
        let harness = try makeHarness()
        let connection = harness.connect(agent: agent)
        XCTAssertEqual(connection.handshake(), .success)
        XCTAssertEqual(subscriptions(connection)?.contains(NetworkFlowEvent.urlPathsSubscriptionName), true)
        XCTAssertEqual(set(connection, NetworkFlowEvent.urlPathsSubscriptionName, false), true)
        XCTAssertEqual(subscriptions(connection)?.contains(NetworkFlowEvent.urlPathsSubscriptionName), false)
        XCTAssertEqual(set(connection, "new_flow", true), true)
        XCTAssertTrue(flows.play())
        XCTAssertTrue(waitUntil { self.receivedFlows().count == 1 })
        XCTAssertEqual(receivedFlows().first?.event.networkFlow?.url, "https://en.wikipedia.org")
        connection.invalidate()
        XCTAssertTrue(waitUntil { harness.owner == nil })
        XCTAssertNil(flows.socket, "Capture stopped with its owner")
        let again = harness.connect(agent: agent)
        defer { again.invalidate() }
        XCTAssertEqual(again.handshake(), .success)
        let names = try XCTUnwrap(subscriptions(again))
        XCTAssertFalse(names.contains(NetworkFlowEvent.urlPathsSubscriptionName))
        XCTAssertTrue(names.contains("new_flow"), "The flows outlive the session too")
        XCTAssertNotNil(flows.socket)
        let restarted = try makeHarness(flows: FlowClientHarness())
        let fresh = restarted.connect()
        defer { fresh.invalidate() }
        XCTAssertEqual(fresh.handshake(), .success)
        XCTAssertEqual(subscriptions(fresh)?.contains(NetworkFlowEvent.urlPathsSubscriptionName), true)
    }

    /// A flow event is refused when the client can't open its socket, and isn't reported as subscribed.
    func testAnUnreadableMacRefusesTheFlows() throws {
        let harness = try makeHarness(flows: FlowClientHarness(refusing: true))
        let connection = harness.connect()
        defer { connection.invalidate() }
        XCTAssertEqual(connection.handshake(), .success)
        XCTAssertEqual(set(connection, "new_flow", true), false)
        XCTAssertEqual(subscriptions(connection)?.contains("new_flow"), false)
    }

    /// Turning the flows off and on again at once leaves them recording: the client's socket is open after.
    func testOffThenOnAtOnceKeepsRecording() throws {
        let harness = try makeHarness()
        let connection = harness.connect(agent: agent)
        defer { connection.invalidate() }
        XCTAssertEqual(connection.handshake(), .success)
        XCTAssertEqual(set(connection, "new_flow", true), true)
        let replies = Recorded<Bool>()
        let proxy = connection.remoteObjectProxyWithErrorHandler { _ in } as? SensorProtocol
        proxy?.setSubscription("new_flow", enabled: false, reply: replies.append)
        proxy?.setSubscription("new_flow", enabled: true, reply: replies.append)
        XCTAssertTrue(waitUntil { replies.all.count == 2 })
        XCTAssertEqual(replies.all, [true, true])
        XCTAssertNotNil(flows.socket)
        XCTAssertTrue(flows.play())
        XCTAssertTrue(waitUntil { self.receivedFlows().count == 1 })
    }
}
