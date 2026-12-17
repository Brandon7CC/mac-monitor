//
//  RecordSchemaNilTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/16/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Keys that can be nil
/// Pins what ``RecordSchema/canBeNil(_:event:)`` reads of the telemetry schema: a key is `nil` when it's left out of
/// the record or null in it, and a key below one that can be is `nil` too. An event's keys count the event as present
/// only when it's the event the predicate is about.
final class RecordSchemaNilTests: XCTestCase {
    /// A key the schema requires and doesn't let be null is never `nil`, once its event is the one picked.
    func testARequiredKeyIsNeverNil() {
        XCTAssertFalse(RecordSchema.canBeNil("process.pid", event: nil))
        XCTAssertFalse(RecordSchema.canBeNil("process.pid", event: "exec"))
        XCTAssertFalse(RecordSchema.canBeNil("process.executable.path", event: nil))
        XCTAssertFalse(RecordSchema.canBeNil("event.exec.command_line", event: "exec"))
        XCTAssertFalse(RecordSchema.canBeNil("event.exec.target.pid", event: "exec"))
        XCTAssertFalse(RecordSchema.canBeNil("event.exec.args", event: "exec"))
    }

    /// A key under an event's object is missing from a record of any other event, so any event and another event
    /// than the key's both leave it able to be `nil`.
    func testAnEventsKeysAreMissingFromOtherEvents() {
        XCTAssertTrue(RecordSchema.canBeNil("event.exec.command_line", event: nil))
        XCTAssertTrue(RecordSchema.canBeNil("event.exec.command_line", event: "close"))
        XCTAssertTrue(RecordSchema.canBeNil("event.exec.target.pid", event: nil))
    }

    /// A key the schema lets be null, or doesn't require, can be `nil` with its event picked.
    func testAnOptionalOrNullableKeyCanBeNil() {
        XCTAssertTrue(RecordSchema.canBeNil("process.signing_id", event: "exec"))
        XCTAssertTrue(RecordSchema.canBeNil("process.team_id", event: nil))
        XCTAssertTrue(RecordSchema.canBeNil("process.euid_human", event: "exec"))
        XCTAssertTrue(RecordSchema.canBeNil("event.exec.executable_age_ms", event: "exec"))
        XCTAssertTrue(RecordSchema.canBeNil("event.exec.dyld_exec_path", event: "exec"))
    }

    /// A key below an object that can be null or missing is `nil` when the object is.
    func testAKeyBelowANullObjectCanBeNil() {
        XCTAssertNotEqual(RecordSchema.lookup("thread.thread_id"), .absent)
        XCTAssertTrue(RecordSchema.canBeNil("thread.thread_id", event: "exec"))
        XCTAssertTrue(RecordSchema.canBeNil("event.exec.script.path", event: "exec"))
    }

    /// An array's size is a number the record always has.
    func testACountIsNeverNil() {
        for count in ["event.exec.args.@count", "event.exec.env.@count", "event.exec.ancestor_keys.@count"] {
            XCTAssertEqual(RecordSchema.lookup(count), .kind(.number), count)
            XCTAssertFalse(RecordSchema.canBeNil(count, event: nil), count)
            XCTAssertFalse(RecordSchema.canBeNil(count, event: "exec"), count)
        }
    }

    /// A key path the schema doesn't have can't be told, so it can be `nil`.
    func testAKeyTheSchemaDoesNotHaveCanBeNil() {
        XCTAssertTrue(RecordSchema.canBeNil("someone.own_key", event: "exec"))
        XCTAssertTrue(RecordSchema.canBeNil("", event: nil))
    }
}
