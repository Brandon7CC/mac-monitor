//
//  IndicatorEditingEventsTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/11/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - The events an editor opens with
/// Pins the events an editor's window opens Start from an Event with: kept through the window's JSON, none for a
/// window saved before them or once they've opened it, and no part of which window it is.
final class IndicatorEditingEventsTests: XCTestCase {
    func testEventsRoundTripThroughJSON() throws {
        let events = [UUID(), UUID()]
        let editing = IndicatorEditing.new(.new(), events: events)
        let decoded = try JSONDecoder().decode(IndicatorEditing.self, from: JSONEncoder().encode(editing))
        XCTAssertEqual(decoded.events, events)
        XCTAssertEqual(decoded.indicator, editing.indicator)
        XCTAssertTrue(decoded.isNew)
        XCTAssertEqual(IndicatorEditing.existing(.new()).events, [])
    }

    func testAWindowSavedWithoutEventsHasNone() throws {
        let editing = IndicatorEditing.existing(.new())
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(editing)) as? [String: Any])
        XCTAssertNotNil(object.removeValue(forKey: "events"))
        let decoded = try JSONDecoder().decode(IndicatorEditing.self,
                                               from: JSONSerialization.data(withJSONObject: object))
        XCTAssertEqual(decoded.events, [])
        XCTAssertFalse(decoded.isNew)
    }

    func testEventsDontChangeWhichWindowItIs() {
        let indicator = Indicator.new()
        XCTAssertEqual(IndicatorEditing.new(indicator, events: [UUID()]), IndicatorEditing.new(indicator))
    }

    func testAWindowRestoredAfterItsEventsOpenedHasNone() throws {
        let editing = IndicatorEditing.new(.new(), events: [UUID()])
        let kept = editing.withoutEvents()
        XCTAssertEqual(kept, editing)
        XCTAssertEqual(kept.indicator, editing.indicator)
        XCTAssertTrue(kept.isNew)
        let restored = try JSONDecoder().decode(IndicatorEditing.self, from: JSONEncoder().encode(kept))
        XCTAssertEqual(restored.events, [])
        let existing = IndicatorEditing.existing(.new()).withoutEvents()
        XCTAssertFalse(existing.isNew)
    }

    func testSourceRoundTripsAndIsKeptWithoutEvents() throws {
        let source = UUID()
        let editing = IndicatorEditing.new(.new(), source: source)
        let decoded = try JSONDecoder().decode(IndicatorEditing.self, from: JSONEncoder().encode(editing))
        XCTAssertEqual(decoded.source, source)
        XCTAssertEqual(editing.withoutEvents().source, source)
        XCTAssertNil(IndicatorEditing.existing(.new()).source)
    }

    func testAWindowSavedWithoutASourceHasNone() throws {
        let editing = IndicatorEditing.new(.new(), source: UUID())
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(editing)) as? [String: Any])
        XCTAssertNotNil(object.removeValue(forKey: "source"))
        let decoded = try JSONDecoder().decode(IndicatorEditing.self,
                                               from: JSONSerialization.data(withJSONObject: object))
        XCTAssertNil(decoded.source)
    }
}
