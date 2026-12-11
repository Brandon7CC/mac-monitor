//
//  IndicatorCompilerSubqueryTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/8/26.
//

import XCTest
import EndpointSecurity
@testable import SutroESFramework


// MARK: - SUBQUERY over an array of objects
/// Pins `SUBQUERY(collection, $x, ...).@count` as the Security Extension runs it: each collection's keys read as the
/// record has them, one value for each object, verdicts that are `NSPredicate`'s on the record, what the compiler
/// refuses and why, what a refused read leaves undecided, and what a hit lists.
final class IndicatorCompilerSubqueryTests: XCTestCase {
    /// The payload test a rule on execs starts with.
    static let exec = "event.exec != nil AND "

    /// - Parameters:
    ///   - number: The descriptor's number.
    ///   - type: Its `PROX_FDTYPE_*`.
    ///   - pipe: A pipe's ID.
    /// - Returns: A descriptor as an exec lists it.
    private static func descriptor(_ number: Int32, _ type: Int32 = PROX_FDTYPE_PIPE,
                                   pipe: UInt64 = 0) -> FileDescriptor {
        var fd = es_fd_t()
        fd.fd = number
        fd.fdtype = UInt32(type)
        fd.pipe.pipe_id = pipe
        return FileDescriptor(from: fd)
    }

    /// Execs whose descriptors differ: none, three pipes, sockets on 0 to 2 and one more, one pipe on two numbers,
    /// and forty.
    private func execs() throws -> [Message] {
        let shapes: [[FileDescriptor]] = [
            [],
            [Self.descriptor(0, pipe: 7), Self.descriptor(1, pipe: 8), Self.descriptor(2, pipe: 9)],
            [0, 1, 2, 5].map { Self.descriptor($0, PROX_FDTYPE_SOCKET) },
            [Self.descriptor(0, PROX_FDTYPE_VNODE), Self.descriptor(1, pipe: 1_757_551),
             Self.descriptor(2, PROX_FDTYPE_VNODE), Self.descriptor(10, pipe: 1_757_551)],
            (0..<40).map { Self.descriptor($0, $0 % 2 == 0 ? PROX_FDTYPE_PIPE : PROX_FDTYPE_VNODE, pipe: UInt64($0)) },
        ]
        return try shapes.map { fds in try corpusExec { $0.fds = fds } }
    }

    /// Conditions on descriptors and certificates, each operator a count takes, missing keys, and a `SUBQUERY`
    /// beside a comparison of the event.
    static let predicates = [
        #"SUBQUERY(event.exec.fds, $fd, $fd.fd == 0 AND $fd.type == "PROX_FDTYPE_PIPE").@count > 0"#,
        #"SUBQUERY(event.exec.fds, $fd, $fd.fd <= 2 AND $fd.type == "PROX_FDTYPE_SOCKET").@count == 3"#,
        "SUBQUERY(event.exec.fds, $fd, $fd.pipe.pipe_id == nil).@count >= 2",
        "SUBQUERY(event.exec.fds, $fd, $fd.pipe.pipe_id != nil).@count != 0",
        "SUBQUERY(event.exec.fds, $fd, $fd.fdtype IN {1, 2}).@count < 2",
        #"SUBQUERY(event.exec.fds, $fd, NOT $fd.type BEGINSWITH[c] "prox_fdtype_p").@count <= 1"#,
        "SUBQUERY(event.exec.fds, $fd, $fd.fd > 30 OR $fd.pipe.pipe_id == 1757551).@count == 2",
        "SUBQUERY(event.exec.fds, $fd, TRUEPREDICATE).@count == 0",
        #"SUBQUERY(event.exec.certificate_chain, $c, $c.summary CONTAINS "Apple").@count > 0"#,
        "SUBQUERY(event.exec.certificate_chain, $c, $c.summary != nil).@count == 0",
        #"event.exec.target.executable.name != "x" AND SUBQUERY(event.exec.fds, $f, $f.fd == 1).@count == 1"#,
    ]

    /// Each key of each collection the Security Extension reads has, on every event the tests have, the record's
    /// values: one for each object, `nil` where an object doesn't have it. A record leaves out an empty certificate
    /// chain, which reads as no objects, as an empty one does.
    func testEveryCollectionsKeysAreTheRecords() throws {
        let keys = RecordSchema.elements.compactMap { path, lookup -> IndicatorField? in
            guard case .kind = lookup else { return nil }
            return try? IndicatorField.element(path)
        }
        XCTAssertEqual(Set(keys.map(\.path)), [
            "event.authorization_judgement.results.granted", "event.authorization_judgement.results.id",
            "event.authorization_judgement.results.right_name", "event.authorization_judgement.results.rule_class",
            "event.authorization_judgement.results.rule_class_string", "event.exec.certificate_chain.summary",
            "event.exec.certificate_chain.thumbprint", "event.exec.fds.fd", "event.exec.fds.fdtype",
            "event.exec.fds.pipe.pipe_id", "event.exec.fds.type",
        ])
        XCTAssertEqual(RecordSchema.collections,
                       Set(RecordKeyPaths.shared.nodes.keys.filter(RecordKeyPaths.shared.isCollection)),
                       "The engine and the predicate guard go through the same arrays.")
        let trie = RecordPathTrie(keys)
        let messages = try SyntheticCorpus.records().map(\.message) + allFixtureMessages() + execs()
        let records = try MessageValuesParityTests().records(of: messages)
        var valued = Set<String>()
        for (message, record) in zip(messages, records) {
            var read: [IndicatorField: IndicatorValue] = [:]
            trie.read(message) { field, value in read[field] = value }
            for field in keys {
                let collection = RecordSchema.collections.first { field.path.hasPrefix($0 + ".") } ?? ""
                let key = String(field.path.dropFirst(collection.count + 1))
                let objects = record.values.value(forKeyPath: collection) as? [NSDictionary]
                let theirs: IndicatorValue = objects.map { objects in
                    .elements(ContiguousArray(objects.map { IndicatorValue(object: $0.value(forKeyPath: key)) ?? .null
                    }))
                } ?? .null
                var mine = read[field] ?? .null
                if mine == .elements([]), theirs.isNull { mine = .null }
                XCTAssertEqual(mine, theirs, "\(field.path) on \(message.es_event_type ?? "?")")
                if case .elements(let column) = theirs, column.contains(where: { !$0.isNull }) {
                    valued.insert(field.path)
                }
            }
        }
        XCTAssertTrue(valued.isSuperset(of: ["event.exec.fds.fd", "event.exec.fds.pipe.pipe_id",
                                             "event.exec.fds.type"]), "\(valued.sorted())")
    }

    /// The Security Extension's verdict on each exec is `NSPredicate`'s on its record, as `--predicate` and the search
    /// evaluate it.
    func testVerdictsAreNSPredicates() throws {
        let messages = try execs() + [try corpusExec()]
        let records = try MessageValuesParityTests().records(of: messages)
        var both = Set<Bool>()
        for source in Self.predicates {
            let program = try IndicatorCompiler.compile(Self.exec + source).get().program
            let predicate = try StreamFilter.Predicate(source)
            let search = try StreamFilter.Predicate(source, for: .search)
            for (message, record) in zip(messages, records) {
                let theirs = try predicate.evaluate(on: record.values)
                XCTAssertEqual(try search.evaluate(on: record.values), theirs, source)
                XCTAssertEqual(verdict(program, on: message).0, IndicatorVerdict(theirs),
                               "\(source) on \(message.event.exec?.fds.count ?? 0) descriptors")
                both.insert(theirs)
            }
        }
        XCTAssertEqual(both, [true, false])
    }

    /// The program reads as the predicate does, its variable `$x`, and reads back as itself.
    func testTheProgramWritesItsSubquery() throws {
        let source = #"SUBQUERY(event.exec.fds, $fd, $fd.fd == 0 AND $fd.type == "PROX_FDTYPE_PIPE").@count > 0"#
        let program = try IndicatorCompiler.compile(Self.exec + source).get().program
        let written = #"SUBQUERY(event.exec.fds, $x, ($x.fd == 0 AND $x.type == "PROX_FDTYPE_PIPE")).@count > 0"#
        XCTAssertEqual(program.description, written)
        XCTAssertEqual(program.nodes.map(\.kind), [.subquery, .and, .compare, .compare])
        XCTAssertEqual(try IndicatorCompiler.compile(Self.exec + written).get().program, program)
        XCTAssertEqual(Set(program.fields.map(\.path)), ["event.exec.fds.@count", "event.exec.fds.fd",
                                                         "event.exec.fds.type"])
    }

    /// What isn't a `SUBQUERY` of an array of objects, compared by its count with a whole number, on its objects'
    /// keys and constants alone, is refused, saying why.
    func testWhatItRefuses() {
        let unsupported: [(String, String)] = [
            ("SUBQUERY(event.exec.fds, $fd, $fd.fd == 0).@count IN {1, 2}",
             "IN, in SUBQUERY(event.exec.fds, $fd, $fd.fd == 0).@count IN {1, 2}: a SUBQUERY's .@count is compared "
                + "with a whole number"),
            ("SUBQUERY(event.exec.fds, $fd, $fd.fd == $fd.fdtype).@count > 0",
             "$fd.fd == $fd.fdtype inside a SUBQUERY: its conditions compare its objects' keys with constants"),
        ]
        for (source, part) in unsupported {
            XCTAssertEqual(IndicatorCompiler.problem(with: Self.exec + source), .unsupported(part), source)
        }
        for number in ["0.5", "-1", "\"1\"", "YES"] {
            let source = "SUBQUERY(event.exec.fds, $fd, $fd.fd == 0).@count == \(number)"
            guard case .mismatchedTypes = IndicatorCompiler.problem(with: Self.exec + source) else {
                return XCTFail(source)
            }
        }
        XCTAssertEqual(IndicatorCompiler.problem(with: Self.exec + "0 < SUBQUERY(event.exec.fds, $fd, $fd.fd == 0)"
                                                 + ".@count"),
                       .unsupported("0 < SUBQUERY(event.exec.fds, $fd, $fd.fd == 0).@count: a SUBQUERY's .@count goes "
                                    + "on the left, compared with a whole number"))
        XCTAssertEqual(IndicatorCompiler.problem(with: Self.exec + "SUBQUERY(event.exec.fds, $fd, $fd.pipe == nil)"
                                                 + ".@count > 0"),
                       .unservedKind("event.exec.fds.pipe", "it's an object"))
        XCTAssertEqual(IndicatorCompiler.problem(with: Self.exec + "SUBQUERY(indicators, $i, $i.name == \"x\")"
                                                 + ".@count > 0"),
                       .unservedKind("indicators", "the Security Extension writes it once it has evaluated the "
                                     + "event's indicators"))
    }

    /// A key path inside an array of objects, compared on its own, is refused pointing to the `SUBQUERY` that
    /// compares it, with its collection and key. An object inside one names a key below it. A `SUBQUERY` that does
    /// so runs.
    func testAPathInsideAListPointsToItsSubquery() {
        let cases: [(path: String, collection: String, key: String, variable: String)] = [
            ("event.exec.fds.type", "event.exec.fds", "type", "fd"),
            ("event.exec.fds.fd", "event.exec.fds", "fd", "fd"),
            ("event.exec.fds.pipe", "event.exec.fds", "pipe.pipe_id", "fd"),
            ("event.exec.certificate_chain.summary", "event.exec.certificate_chain", "summary", "c"),
        ]
        for (path, collection, key, variable) in cases {
            let problem = IndicatorCompiler.problem(with: Self.exec + "\(path) != nil")
            XCTAssertEqual(problem, .insideList(path, collection: collection, key: key), path)
            XCTAssertEqual(problem?.description, """
                '\(path)' is inside a list of objects. In Text, match one of them with SUBQUERY(\(collection), \
                $\(variable), $\(variable).\(key) == ...).@count > 0.
                """)
        }
        let subquery = #"SUBQUERY(event.exec.fds, $fd, $fd.fd == 0 AND $fd.type == "PROX_FDTYPE_PIPE").@count > 0"#
        XCTAssertNil(IndicatorCompiler.problem(with: Self.exec + subquery))
        XCTAssertNil(ownIndicator("Mine", Self.exec + subquery).sensorProblem)
        XCTAssertEqual(IndicatorCompiler.problem(with: Self.exec + "indicators.name != nil"),
                       .unservedKind("indicators.name", "the Security Extension writes it once it has evaluated "
                                     + "the event's indicators"))
    }

    /// `MATCHES` inside a `SUBQUERY` is bounded, as it is outside one, wherever the `SUBQUERY` is: a comparison's
    /// side, a function's argument or a set's member. It matches as `NSPredicate`'s does, and a pattern that isn't a
    /// regular expression is refused as the predicate is read. The Security Extension doesn't evaluate `MATCHES`.
    func testMatchesInsideIsBounded() throws {
        let subquery = #"SUBQUERY(event.exec.fds, $fd, $fd.type MATCHES "PATTERN")"#
        let forms = ["\(subquery).@count >= 3", "\(subquery).@count + 0 >= 3", "abs(\(subquery).@count) >= 3",
                     "count(\(subquery)) >= 3", "3 IN {\(subquery).@count, 4}"]
        let records = try MessageValuesParityTests().records(of: execs())
        var both = Set<Bool>()
        for form in forms {
            let source = form.replacingOccurrences(of: "PATTERN", with: "PROX_FDTYPE_(PIPE|SOCKET)")
            for audience in [PredicateAudience.commandLine, .search] {
                let predicate = try StreamFilter.Predicate(source, for: audience)
                for record in records {
                    let theirs = NSPredicate(format: source).evaluate(with: record.values)
                    XCTAssertEqual(try predicate.evaluate(on: record.values), theirs, "\(form) for \(audience)")
                    both.insert(theirs)
                }
                let invalid = form.replacingOccurrences(of: "PATTERN", with: "(")
                XCTAssertThrowsError(try StreamFilter.Predicate(invalid, for: audience), "\(form) for \(audience)")
            }
        }
        XCTAssertEqual(both, [true, false])
    }

    /// The predicate guard refuses, for every audience, a `SUBQUERY` of what isn't an array of objects, one inside
    /// another, a key path of the record in its conditions, and a key its objects don't have.
    func testTheGuardsRefusals() {
        let refused: [(String, String)] = [
            (#"SUBQUERY(event.exec.args, $a, $a == "x").@count > 0"#, "it compares one event at a time, so a "
                + "SUBQUERY goes through an array of objects"),
            ("SUBQUERY(event.exec.fds, $fd, SUBQUERY(event.exec.fds, $g, $g.fd == 1).@count > 0).@count > 0",
             "can't put a SUBQUERY inside another"),
            (#"SUBQUERY(event.exec.fds, $fd, event.exec.target.executable.name == "sh").@count > 0"#,
             "its conditions compare the keys of event.exec.fds's objects, as $fd.fd."),
            ("SUBQUERY(event.exec.fds, $fd, $fd.pipeid == 1).@count > 0",
             "can't use '$fd.pipeid': event.exec.fds's objects have no key 'pipeid'."),
            ("SUBQUERY(event.exec.fds, $fd, $fd.pipe.id == 1).@count > 0",
             "can't use '$fd.pipe.id': '$fd.pipe' has no key 'id'."),
            ("SUBQUERY(event.exec.fds, $FD, $fd.fd == 1).@count > 0", "variables outside a SUBQUERY"),
        ]
        for (source, reason) in refused {
            for audience in [PredicateAudience.commandLine, .indicator] {
                XCTAssertThrowsError(try StreamFilter.Predicate(source, for: audience), source) { error in
                    let message = (error as? CommandLineUsageError)?.message ?? ""
                    XCTAssertTrue(message.contains(reason), message)
                }
            }
        }
    }

    /// In the search and `--predicate`, an object's key that's one value isn't compared with `ANY` or `ALL`, which
    /// fails on every event, and one that's a list isn't compared as one value, which matches nothing. An indicator's
    /// are left to its compiler.
    func testTheGuardChecksAnObjectsListsAndValues() throws {
        let refused: [(String, String)] = [
            ("SUBQUERY(event.exec.fds, $fd, ANY $fd.fd == 1).@count > 0",
             "$fd.fd is one value of each of event.exec.fds's objects, so it's compared without ANY or ALL."),
            (#"SUBQUERY(indicators, $i, $i.matched == "x").@count > 0"#, "$i.matched is a list."),
        ]
        for (source, reason) in refused {
            XCTAssertThrowsError(try StreamFilter.Predicate(source, for: .search), source) { error in
                let message = (error as? CommandLineUsageError)?.message ?? ""
                XCTAssertTrue(message.contains(reason), message)
            }
        }
        XCTAssertThrowsError(try StreamFilter.Predicate(refused[0].0), refused[0].0)
        XCTAssertNoThrow(try StreamFilter.Predicate(#"SUBQUERY(indicators, $i, ANY $i.matched == "x").@count > 0"#,
                                                    for: .search))
    }

    /// Each object is charged from the event's budget. One that's refused may count or not, so a count the objects
    /// already decided stands, and one they don't is undetermined.
    func testARefusedObjectLeavesTheCountUndecided() throws {
        let message = try execs()[4]
        let first = try IndicatorCompiler.compile(Self.exec + "SUBQUERY(event.exec.fds, $fd, $fd.fd == 0).@count > 0")
            .get().program
        XCTAssertEqual(verdict(first, on: message).0, .yes)
        XCTAssertEqual(verdict(first, on: message, limit: ScanCost.element(0)).0, .yes, "Decided by the first.")
        XCTAssertEqual(verdict(first, on: message, limit: 0).0, .unknown)
        let all = try IndicatorCompiler.compile(Self.exec + "SUBQUERY(event.exec.fds, $fd, $fd.fd >= 0).@count == 40")
            .get().program
        XCTAssertEqual(verdict(all, on: message).0, .yes)
        let (refused, values) = verdict(all, on: message, limit: ScanCost.element(0) * 39)
        XCTAssertEqual(refused, .unknown)
        XCTAssertNotEqual(values.scan.refusals, 0)
    }

    /// Each object is charged a visit for each comparison and constant of its conditions, since comparing a number or
    /// a literal charges nothing of its own: wider conditions run out of the allowance on fewer objects.
    func testEachObjectIsChargedByItsConditions() throws {
        let message = try execs()[4]
        let wide = try IndicatorCompiler.compile(Self.exec + "SUBQUERY(event.exec.fds, $fd, $fd.fd < 0 OR "
                                                 + "$fd.fdtype IN {90, 91, 92}).@count == 0").get().program
        let perObject = ScanCost.element(0) * 4
        XCTAssertEqual(verdict(wide, on: message, limit: perObject * 40).0, .yes)
        XCTAssertEqual(verdict(wide, on: message, limit: perObject * 40 - 1).0, .unknown)
    }

    /// A hit lists what the first object that matched matched, under each key's path from the record.
    func testAHitListsTheFirstObjectThatMatched() throws {
        let message = try execs()[1]
        let indicator = ownIndicator("Mine", Self.exec + "SUBQUERY(event.exec.fds, $fd, $fd.fd >= 1 AND "
                                     + #"$fd.type == "PROX_FDTYPE_PIPE").@count == 2"#)
        let compiled = CompiledIndicators([indicator])
        XCTAssertEqual(compiled.problems.map(\.reason), [])
        var values = MessageValueCache()
        let hit = try XCTUnwrap(compiled.hits(for: message, values: &values).first)
        XCTAssertEqual(hit.matched, [IndicatorMatchedField(field: "event.exec.fds.fd", value: .integer(1)),
                                     IndicatorMatchedField(field: "event.exec.fds.type",
                                                           value: .string("PROX_FDTYPE_PIPE"))])
    }
}
