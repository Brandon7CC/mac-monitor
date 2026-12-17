//
//  IndicatorCompilerAnyTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/11/26.
//

import XCTest
import EndpointSecurity
@testable import SutroESFramework


// MARK: - ANY of a key inside an array of objects
/// Pins `ANY` of one key of an array's objects as the one-condition `SUBQUERY` that means it: the same program, the
/// same verdicts on the record and in the Security Extension, `NOT ANY` and `NONE` as no object holding, and the same
/// refusals.
final class IndicatorCompilerAnyTests: XCTestCase {
    /// The payload test a rule on execs starts with.
    private static let exec = "event.exec != nil AND "

    /// Each `ANY` form beside the `SUBQUERY` it means, over every array of objects the Security Extension reads.
    private static let pairs: [(any: String, subquery: String)] = [
        (#"ANY event.exec.fds.type == "PROX_FDTYPE_PIPE""#,
         #"SUBQUERY(event.exec.fds, $fd, $fd.type == "PROX_FDTYPE_PIPE").@count > 0"#),
        ("ANY event.exec.fds.pipe.pipe_id == 4242",
         "SUBQUERY(event.exec.fds, $fd, $fd.pipe.pipe_id == 4242).@count > 0"),
        ("ANY event.exec.fds.pipe.pipe_id == nil", "SUBQUERY(event.exec.fds, $fd, $fd.pipe.pipe_id == nil).@count > 0"),
        ("ANY event.exec.fds.pipe.pipe_id != nil", "SUBQUERY(event.exec.fds, $fd, $fd.pipe.pipe_id != nil).@count > 0"),
        ("ANY event.exec.fds.fd IN {5, 10}", "SUBQUERY(event.exec.fds, $fd, $fd.fd IN {5, 10}).@count > 0"),
        ("ANY event.exec.fds.fd >= 30", "SUBQUERY(event.exec.fds, $fd, $fd.fd >= 30).@count > 0"),
        (#"ANY event.exec.fds.type BEGINSWITH[c] "prox_fdtype_s""#,
         #"SUBQUERY(event.exec.fds, $fd, $fd.type BEGINSWITH[c] "prox_fdtype_s").@count > 0"#),
        (#"ANY event.exec.fds.type != "PROX_FDTYPE_VNODE""#,
         #"SUBQUERY(event.exec.fds, $fd, $fd.type != "PROX_FDTYPE_VNODE").@count > 0"#),
        (#"NOT ANY event.exec.fds.type == "PROX_FDTYPE_SOCKET""#,
         #"NOT SUBQUERY(event.exec.fds, $fd, $fd.type == "PROX_FDTYPE_SOCKET").@count > 0"#),
        (#"NONE event.exec.fds.type == "PROX_FDTYPE_SOCKET""#,
         #"NOT SUBQUERY(event.exec.fds, $fd, $fd.type == "PROX_FDTYPE_SOCKET").@count > 0"#),
        (#"ANY event.exec.certificate_chain.summary CONTAINS "Apple""#,
         #"SUBQUERY(event.exec.certificate_chain, $c, $c.summary CONTAINS "Apple").@count > 0"#),
    ]

    /// Execs whose descriptors differ: none, three pipes, sockets, a vnode and pipe 4242, and forty.
    private func execs() throws -> [Message] {
        let shapes: [[FileDescriptor]] = [
            [],
            [Self.descriptor(0, pipe: 7), Self.descriptor(1, pipe: 8), Self.descriptor(2, pipe: 9)],
            [0, 1, 2, 5].map { Self.descriptor($0, PROX_FDTYPE_SOCKET) },
            [Self.descriptor(0, PROX_FDTYPE_VNODE), Self.descriptor(1, pipe: 4242), Self.descriptor(10, pipe: 4242)],
            (0..<40).map { Self.descriptor($0, $0 % 2 == 0 ? PROX_FDTYPE_PIPE : PROX_FDTYPE_VNODE, pipe: UInt64($0)) },
        ]
        return try shapes.map { fds in try corpusExec { $0.fds = fds } } + [try corpusExec()]
    }

    /// `ANY` of a key compiles to the program its `SUBQUERY` compiles to, on the same event types. `NOT ANY` and
    /// `NONE` compile to `NOT` of it.
    func testAnyCompilesToItsSubquery() throws {
        for (any, subquery) in Self.pairs {
            let mine = try IndicatorCompiler.compile(Self.exec + any).get()
            XCTAssertEqual(mine, try IndicatorCompiler.compile(Self.exec + subquery).get(), any)
        }
        let none = try IndicatorCompiler.compile(Self.exec + #"NONE event.exec.fds.type == "PROX_FDTYPE_SOCKET""#)
            .get().program
        XCTAssertEqual(none.nodes.map(\.kind), [.not, .subquery, .compare])
        XCTAssertEqual(none.description,
                       #"NOT SUBQUERY(event.exec.fds, $x, $x.type == "PROX_FDTYPE_SOCKET").@count > 0"#)
        let results = "ANY event.authorization_judgement.results.granted == YES"
        XCTAssertEqual(try IndicatorCompiler.compile("event.authorization_judgement != nil AND " + results).get(),
                       try IndicatorCompiler.compile("event.authorization_judgement != nil AND SUBQUERY("
                                                     + "event.authorization_judgement.results, $r, $r.granted == YES)"
                                                     + ".@count > 0").get())
    }

    /// On every exec, the Security Extension's verdict on `ANY` is its `SUBQUERY`'s, and so is the verdict of the
    /// predicate on the record, for `--predicate`, the search and an indicator's preview. `ANY` alone, as
    /// `NSPredicate` reads it, reads a descriptor without a pipe as `NSNull`, so its `== nil` never holds.
    func testAnyMatchesWhatItsSubqueryMatches() throws {
        let messages = try execs()
        let records = try MessageValuesParityTests().records(of: messages)
        var both = Set<Bool>()
        for (any, subquery) in Self.pairs {
            let program = try IndicatorCompiler.compile(Self.exec + any).get().program
            for (message, record) in zip(messages, records) {
                let theirs = try StreamFilter.Predicate(subquery, for: .search).evaluate(on: record.values)
                for audience in [PredicateAudience.commandLine, .search, .indicator] {
                    XCTAssertEqual(try StreamFilter.Predicate(any, for: audience).evaluate(on: record.values), theirs,
                                   "\(any) for \(audience.name) on \(message.event.exec?.fds.count ?? 0) descriptors")
                }
                XCTAssertEqual(verdict(program, on: message).0, IndicatorVerdict(theirs), any)
                both.insert(theirs)
            }
        }
        XCTAssertEqual(both, [true, false])
        let pipes = try XCTUnwrap(records.dropFirst(3).first)
        XCTAssertFalse(NSPredicate(format: "ANY event.exec.fds.pipe.pipe_id == nil").evaluate(with: pipes))
        XCTAssertTrue(try StreamFilter.Predicate("ANY event.exec.fds.pipe.pipe_id == nil").evaluate(on: pipes.values))
    }

    /// The Mac's indicator matcher, which the editor's preview and stored events use, finds what the Security
    /// Extension does.
    func testTheMatcherFindsWhatTheSecurityExtensionFinds() throws {
        let indicator = ownIndicator("Pipe 4242", Self.exec + "ANY event.exec.fds.pipe.pipe_id == 4242")
        let matched = try assertVerdictParity(execs(), indicators: [indicator])
        XCTAssertEqual(matched, [indicator.id: 1])
    }

    /// What its `SUBQUERY` refuses, `ANY` refuses alike: a constant of another kind, an order of strings, and an
    /// object. `ALL` stays refused, as for an array of strings, and a key alone points to `ANY` first.
    func testWhatItRefuses() {
        let refused: [(any: String, subquery: String)] = [
            ("ANY event.exec.fds.type == 4", "SUBQUERY(event.exec.fds, $fd, $fd.type == 4).@count > 0"),
            (#"ANY event.exec.fds.fd == "4""#, #"SUBQUERY(event.exec.fds, $fd, $fd.fd == "4").@count > 0"#),
            (#"ANY event.exec.fds.type < "b""#, #"SUBQUERY(event.exec.fds, $fd, $fd.type < "b").@count > 0"#),
            ("ANY event.exec.fds.fd CONTAINS 1", "SUBQUERY(event.exec.fds, $fd, $fd.fd CONTAINS 1).@count > 0"),
            ("ANY event.exec.fds.pipe == nil", "SUBQUERY(event.exec.fds, $fd, $fd.pipe == nil).@count > 0"),
        ]
        for (any, subquery) in refused {
            let problem = IndicatorCompiler.problem(with: Self.exec + any)
            XCTAssertNotNil(problem, any)
            XCTAssertEqual(problem, IndicatorCompiler.problem(with: Self.exec + subquery), any)
        }
        XCTAssertEqual(IndicatorCompiler.problem(with: Self.exec + "ALL event.exec.fds.fd > 2"),
                       .unsupported("ALL, in ALL event.exec.fds.fd > 2"))
        XCTAssertEqual(IndicatorCompiler.problem(with: Self.exec + "event.exec.fds.pipe.pipe_id == 4242"),
                       .insideList("event.exec.fds.pipe.pipe_id", collection: "event.exec.fds", key: "pipe.pipe_id"))
    }
}
