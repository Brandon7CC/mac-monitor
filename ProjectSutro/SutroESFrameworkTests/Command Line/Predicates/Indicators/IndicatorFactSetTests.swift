//
//  IndicatorFactSetTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/11/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - An event's facts
/// Pins what Start from an Event offers for one event: only the type and the event's subject ticked, never a pid or
/// session as a value, never a target path the store wrote "Not supported" for, nor an exec's, which repeats its
/// program, the command line offered but never ticked or split, a home folder path as any user's, More Facts from the
/// key paths shipped indicators read, and a default predicate the indicator and the builder take.
final class IndicatorFactSetTests: XCTestCase {
    /// - Parameters:
    ///   - set: A fact set.
    ///   - keyPath: A key path.
    /// - Returns: Its fact for the key path.
    /// - Throws: If it has none.
    private func fact(_ set: IndicatorFactSet, _ keyPath: String) throws -> IndicatorFact {
        try XCTUnwrap(set.facts.first { $0.keyPath == keyPath }, keyPath)
    }

    func testAnExecTicksItsTypeAndProgramOnly() throws {
        let set = try factSet(execFactRecord())
        XCTAssertEqual(set.eventKey, "exec")
        XCTAssertEqual(set.title, "curl ran from zsh")
        XCTAssertEqual(set.facts.filter(\.isTicked).map(\.keyPath),
                       ["event.exec", "event.exec.target.executable.path"])
        XCTAssertEqual(set.predicate, "event.exec != nil\nAND event.exec.target.executable.path == \"/usr/bin/curl\"")
        let commandLine = try fact(set, "event.exec.command_line")
        XCTAssertFalse(commandLine.isTicked)
        XCTAssertEqual(commandLine.comparison, .contains)
        XCTAssertEqual(commandLine.text, "")
        XCTAssertEqual(try fact(set, "process.executable.path").label, "Run by")
        XCTAssertEqual(try fact(set, "process.signing_id").label, "Run by signing ID")
        XCTAssertFalse(try fact(set, "process.signing_id").isTicked)
        XCTAssertFalse(try fact(set, "event.exec.target.euid").isTicked)
        let last = Set(set.facts.map { String($0.keyPath.split(separator: ".").last ?? "") })
        XCTAssertTrue(last.isDisjoint(with: ["pid", "pidversion", "session_id", "group_id", "time", "mach_time"]))
        XCTAssertFalse(set.facts.contains { $0.keyPath.contains("audit_token") || $0.keyPath.hasSuffix(".args") })
        XCTAssertFalse(set.facts.contains { $0.keyPath == "event.exec.target.team_id" })
        XCTAssertFalse(set.facts.contains { $0.keyPath == "target_path" })
    }

    func testAnEventWithNoTargetTicksOnlyItsType() throws {
        let set = try factSet(forkFactRecord())
        XCTAssertEqual(IndicatorFactCatalog.subject(eventKey: "fork", record: try forkFactRecord()), nil)
        XCTAssertFalse(set.facts.contains { $0.keyPath == "target_path" })
        XCTAssertFalse(set.facts.contains { $0.text == MessageValues.notSupported })
        XCTAssertEqual(set.facts.filter(\.isTicked).map(\.keyPath), ["event.fork"])
        XCTAssertEqual(set.predicate, "event.fork != nil")
        XCTAssertEqual(set.title, "zsh fork")
    }

    func testTheAppNamesTheType() throws {
        let record = try factRecord("xpc_connect", ["service_name": "com.apple.example"])
        let collections = IndicatorFactCollections(try factCollections)
        let named = try XCTUnwrap(IndicatorFactSet(record: record, collections: collections, typeLabel: "XPC_CONNECT"))
        XCTAssertEqual(named.typeLabel, "XPC_CONNECT")
        XCTAssertEqual(named.facts.first?.text, "XPC_CONNECT")
        XCTAssertEqual(named.predicate, "event.xpc_connect != nil")
        XCTAssertEqual(named.title, "zsh xpc connect")
        XCTAssertEqual(try factSet(record).typeLabel, "Xpc connect")
    }

    func testAHomeFolderPathIsAnyUsersFile() throws {
        let path = "/Users/alice/Documents/report.txt"
        let set = try factSet(factRecord("open", ["file": ["path": path]], process: "/usr/bin/curl", targetPath: path))
        let subject = try fact(set, "target_path")
        XCTAssertTrue(subject.isTicked)
        XCTAssertEqual(subject.comparison, .anyUserLike)
        XCTAssertEqual(subject.comparison.title, "is, for any user")
        XCTAssertEqual(set.predicate, "event.open != nil\nAND target_path LIKE \"/Users/*/Documents/report.txt\"")
        XCTAssertEqual(set.title, "curl open report.txt")
    }

    func testAFlowWritesItsTypeAndTicksTheHost() throws {
        let set = try factSet(flowFactRecord())
        XCTAssertEqual(set.predicate, "event.new_flow != nil\nAND event.new_flow.remote_hostname == \"example.com\"")
        XCTAssertEqual(try fact(set, "event.new_flow.direction").label, "Direction")
        XCTAssertEqual(set.typeLabel, "New flow")
        XCTAssertFalse(set.facts.contains { $0.keyPath == "target_path" })
        XCTAssertEqual(set.title, "curl new flow example.com")
    }

    func testAPredicateThatCantBeUsedIsAProblem() throws {
        let collections = try factCollections
        var set = try factSet(execFactRecord())
        XCTAssertNil(set.problem(with: collections))
        let name = try XCTUnwrap(set.facts.firstIndex { $0.keyPath == "event.exec.target.executable.name" })
        set.facts[name].isTicked = true
        set.facts[name].choose(.inCollection(name: "missing_names", title: "Missing names"))
        XCTAssertFalse(set.needsValue)
        XCTAssertNotNil(set.problem(with: collections))
    }

    func testMoreFactsAreTheKeyPathsShippedIndicatorsRead() throws {
        XCTAssertTrue(IndicatorFactCatalog.shippedKeyPaths.contains("process.is_platform_binary"))
        let record = try factRecord("close", ["modified": true, "unlisted_flag": true], targetPath: "/private/tmp/x")
        let set = try factSet(record)
        XCTAssertFalse(set.facts.contains { $0.keyPath == "event.close.unlisted_flag" })
        let shipped = IndicatorFactCatalog.shippedKeyPaths.filter { $0.hasPrefix("process.") }
            .subtracting(IndicatorFactCatalog.labels.keys)
            .first { !IndicatorFactCatalog.excluded($0) && IndicatorFactCatalog.value(at: $0, in: record) == nil }
        let path = try XCTUnwrap(shipped)
        var extended = record
        var process = try XCTUnwrap(record["process"] as? [String: Any])
        let keys = path.split(separator: ".").dropFirst().map(String.init)
        process = Self.setting(keys, to: "value", in: process)
        extended["process"] = process
        let more = try fact(factSet(extended), path)
        XCTAssertTrue(more.isMore)
        XCTAssertFalse(more.isTicked)
        XCTAssertFalse(try fact(set, "event.close.modified").isMore)
    }

    func testDefaultPredicatesAreUsableAndShownByTheBuilder() throws {
        let home = "/Users/alice/Documents/report.txt"
        let records = [
            try execFactRecord(), try closeFactRecord(),
            try factRecord("open", ["file": ["path": home]], targetPath: home),
            try flowFactRecord(), try forkFactRecord()
        ]
        for record in records {
            let predicate = try factSet(record).predicate
            var indicator = Indicator.new()
            indicator.rule = .event(predicate)
            XCTAssertNil(indicator.problem(with: try factCollections), predicate)
            if case .failure(let refusal) = PredicateBuilder.read(predicate) { XCTFail("\(predicate): \(refusal)") }
        }
    }

    func testARecordWithoutOneEventHasNoFacts() throws {
        let collections = IndicatorFactCollections(try factCollections)
        XCTAssertNil(IndicatorFactSet(record: ["process": [:]], collections: collections))
    }

    /// - Parameters:
    ///   - keys: Keys to a value.
    ///   - value: The value.
    ///   - object: The object to set it in.
    /// - Returns: The object with the value at those keys.
    private static func setting(_ keys: [String], to value: Any, in object: [String: Any]) -> [String: Any] {
        guard let first = keys.first else { return object }
        var object = object
        object[first] = keys.count == 1 ? value
            : setting(Array(keys.dropFirst()), to: value, in: object[first] as? [String: Any] ?? [:])
        return object
    }
}
