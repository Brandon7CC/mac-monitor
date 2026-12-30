//
//  PredicateTextTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 10/23/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Predicate text
/// Pins how a predicate is read before it's parsed: every key path a record has, a whole key path checked and the one
/// meant suggested, a boolean key path alone compared to `YES`, and what completes the word being typed.
final class PredicateTextTests: XCTestCase {
    /// The schema's key paths, with an array's objects' keys after the array's path.
    func testKeyPaths() {
        let keyPaths = RecordKeyPaths.shared
        XCTAssertEqual(keyPaths.nodes["event.exec.target.is_adhoc_signed"]?.type, "boolean")
        XCTAssertEqual(keyPaths.nodes["process.process_age_ms"]?.type, "integer")
        XCTAssertEqual(keyPaths.nodes["event.signal.target.process_age_ms"]?.type, "integer")
        XCTAssertTrue(keyPaths.nodes["es_event_type"]?.values.contains("ES_EVENT_TYPE_NOTIFY_EXEC") == true)
        XCTAssertTrue(keyPaths.nodes[""]?.children.contains("event") == true)
        XCTAssertEqual(keyPaths.validCount(of: ["process", "@count"]), 2)
        XCTAssertEqual(keyPaths.validCount(of: ["create", "destination"]), 0)
        XCTAssertEqual(keyPaths.validCount(of: ["process", "signing_id", "signing_id"]), 2)
        XCTAssertEqual(keyPaths.suggestion(for: ["create", "destination", "existing_file", "name"]),
                       "event.create.destination.existing_file.name")
    }

    /// A key path whose keys are each a record's, but not where it puts them, is refused with the one meant.
    func testMisplacedKeys() {
        let refused = [
            ("SUBQUERY(correlated, $e, $e.create.destination.existing_file.name ENDSWITH 'x').@count > 0",
             "The predicate can't use '$e.create.destination.existing_file.name': 'create' isn't a key at the top of "
             + "a record. Did you mean '$e.event.create.destination.existing_file.name'? Settings > Telemetry Schema "
             + "describes them."),
            ("process.signing_id.signing_id == nil",
             "The predicate can't use 'process.signing_id.signing_id': 'process.signing_id' has no key 'signing_id'."),
        ]
        for (source, message) in refused {
            XCTAssertThrowsError(try StreamFilter.Predicate(source, for: .search), source) { error in
                XCTAssertTrue("\(error)".hasPrefix(message), "\(error)")
            }
        }
    }

    /// A boolean key path alone is compared to `YES`, wherever it stands alone, and nowhere else.
    func testBooleansAlone() throws {
        let cases = [
            ("event.exec.target.is_adhoc_signed AND process.pid == 1",
             "event.exec.target.is_adhoc_signed == YES AND process.pid == 1"),
            ("NOT process.is_platform_binary", "NOT process.is_platform_binary == YES"),
            ("(process.is_platform_binary || process.pid == 1)",
             "(process.is_platform_binary == YES || process.pid == 1)"),
            ("SUBQUERY(events, $e, $e.process.is_platform_binary).@count > 0",
             "SUBQUERY(events, $e, $e.process.is_platform_binary == YES).@count > 0"),
            ("process.is_platform_binary == NO", "process.is_platform_binary == NO"),
            ("context == 'process.is_platform_binary'", "context == 'process.is_platform_binary'"),
            ("process.pid == 1 AND process.is_platform_binary != event.exec.target.is_adhoc_signed",
             "process.pid == 1 AND process.is_platform_binary != event.exec.target.is_adhoc_signed"),
            ("process.pid == 1AND process.is_platform_binary",
             "process.pid == 1AND process.is_platform_binary == YES"),
        ]
        for (source, compared) in cases {
            XCTAssertEqual(PredicateText.comparingBooleans(source), compared, source)
        }
        let source = "event.exec.target.is_adhoc_signed AND SUBQUERY(correlated, $e, "
            + "$e.event.create.destination.existing_file.name ENDSWITH 'apple.me').@count > 0"
        let predicate = try StreamFilter.Predicate(source, for: .search)
        XCTAssertEqual(predicate.source, source)
        let exec: NSDictionary = ["es_event_type": "ES_EVENT_TYPE_NOTIFY_EXEC", "mach_time": 1, "global_seq_num": 1,
                                  "event": ["exec": ["target": ["is_adhoc_signed": true, "audit_token_string": "a"]]]]
        let create: NSDictionary = ["mach_time": 2, "global_seq_num": 2, "process": ["audit_token_string": "a"],
                                    "event": ["create": ["destination": ["existing_file": ["name": "x.apple.me"]]]]]
        try [exec, create].forEach(predicate.collect)
        XCTAssertTrue(try predicate.evaluate(on: exec))
    }

    /// Tab completes a key path's next key, a variable's key path, an array's objects' keys after its `SUBQUERY`
    /// variable, a keyword or related events, a key path by its last key, and inside quotes a value the schema lists.
    func testCompletions() {
        func completions(_ text: String) -> PredicateText.Completion? {
            PredicateText.completions(in: text, at: (text as NSString).length)
        }
        XCTAssertEqual(completions("event.exec.tar")?.words, ["event.exec.target"])
        XCTAssertEqual(completions("process.pid == 1 AND event.exec.tar")?.range, NSRange(location: 21, length: 14))
        XCTAssertTrue(completions("event.exec.")?.words.contains("event.exec.target") == true)
        XCTAssertTrue(completions("SUBQUERY(correlated, $e, $e.proc")?.words.contains("$e.process") == true)
        XCTAssertEqual(completions("SUBQUERY(event.exec.fds, $fd, $fd.")?.words, ["$fd.fd", "$fd.fdtype", "$fd.pipe",
                                                                                   "$fd.type"])
        XCTAssertEqual(completions("subquery(event.exec.fds, $fd, $fd.pipe.p")?.items.map { [$0.word, $0.type] },
                       [["$fd.pipe.pipe_id", "integer"]])
        XCTAssertEqual(completions("SUBQUERY(event.exec.fds, $fd, $fd.fd == 0 AND $fd.ty")?.words, ["$fd.type"])
        XCTAssertNil(completions("SUBQUERY(event.exec.fds, $FD, $fd.ty"), "A variable is bound as written.")
        let quotedHeader = #"SUBQUERY(correlated, $fd, $fd.context == "SUBQUERY(event.exec.fds, $fd") AND $fd.ty"#
        XCTAssertFalse(completions(quotedHeader)?.words.contains("$fd.type") == true, "A string's text isn't one.")
        XCTAssertTrue(completions("SUBQ")?.words.contains("SUBQUERY") == true)
        XCTAssertTrue(completions("corr")?.words.contains("correlated") == true)
        XCTAssertTrue(completions("is_adhoc")?.words.contains("event.exec.target.is_adhoc_signed") == true)
        let quoted = completions(#"es_event_type == "ES_EVENT_TYPE_NOTIFY_EXE"#)
        XCTAssertEqual(quoted?.words.first, "ES_EVENT_TYPE_NOTIFY_EXEC")
        XCTAssertEqual(quoted?.range.location, 18)
        XCTAssertNil(completions("process.pid == "))
        XCTAssertNil(completions(#"es_event_type == "ES_EVENT_TYPE_NOTIFY_EXEC""#))
        XCTAssertNil(completions("nothing.like.this"))
    }

    /// Taking an array of objects, or `SUBQUERY`, writes the `SUBQUERY` shape with the variable the compiler names,
    /// the cursor after its dot, where the variable's keys complete. A `SUBQUERY` goes through each array, an event's
    /// the text names first, and an indicator's only through those the Security Extension reads. A key inside an array
    /// of objects writes `ANY` before it, once. Inside `SUBQUERY(` the array is written alone.
    func testCompletionsWriteShapes() throws {
        func item(_ text: String, _ word: String, for audience: PredicateAudience = .indicator) throws
            -> PredicateText.Completion.Item {
            let found = PredicateText.completions(in: text, at: (text as NSString).length, for: audience)
            return try XCTUnwrap(found?.items.first { $0.word == word }, "\(word) after \(text)")
        }
        func written(_ item: PredicateText.Completion.Item) -> String {
            let text = item.text as NSString
            return text.substring(to: item.caret) + "|" + text.substring(from: item.caret)
        }
        XCTAssertEqual(PredicateText.subqueryShape(of: "event.exec.certificate_chain").text,
                       "SUBQUERY(event.exec.certificate_chain, $c, $c. == ).@count > 0")
        XCTAssertEqual(written(try item("event.exec != nil AND event.exec.f", "event.exec.fds")),
                       "SUBQUERY(event.exec.fds, $fd, $fd.| == ).@count > 0")
        let shape = "SUBQUERY(event.exec.fds, $fd, $fd. == ).@count > 0"
        XCTAssertEqual(written(try item("event.exec != nil AND SUBQ", shape)),
                       "SUBQUERY(event.exec.fds, $fd, $fd.| == ).@count > 0")
        let subquery = try XCTUnwrap(PredicateText.completions(in: "event.exec != nil AND SUBQUERY", at: 30,
                                                               for: .indicator))
        XCTAssertEqual(subquery.words, ["SUBQUERY(event.exec.certificate_chain, $c, $c. == ).@count > 0", shape,
                                        "SUBQUERY(event.authorization_judgement.results, $result, $result. == )"
                                            + ".@count > 0"])
        XCTAssertEqual(PredicateText.completions(in: "SUBQUERY", at: 8, for: .search)?.words.count,
                       RecordSchema.collections.count)
        XCTAssertTrue(PredicateText.completions(in: "SUBQ", at: 4)?.words.contains("SUBQUERY") == true)
        let typed = written(try item("event.exec.fds.ty", "event.exec.fds.type"))
        XCTAssertEqual(typed, "ANY event.exec.fds.type|")
        XCTAssertEqual(written(try item("ANY event.exec.fds.ty", "event.exec.fds.type")), "event.exec.fds.type|")
        XCTAssertEqual(written(try item("ANY event.exec.f", "event.exec.fds")), "event.exec.fds|")
        XCTAssertEqual(written(try item("NONE event.exec.fds.pipe.p", "event.exec.fds.pipe.pipe_id")),
                       "event.exec.fds.pipe.pipe_id|")
        XCTAssertEqual(written(try item("pipe_i", "event.exec.fds.pipe.pipe_id")), "ANY event.exec.fds.pipe.pipe_id|")
        XCTAssertEqual(written(try item("SUBQUERY(event.exec.f", "event.exec.fds")), "event.exec.fds|")
        XCTAssertEqual(written(try item("event.exec.tar", "event.exec.target")), "event.exec.target|")
        let filled = shape.replacingOccurrences(of: "$fd. ", with: "$fd.ty ")
        let caret = PredicateText.subqueryShape(of: "event.exec.fds").caret
        let keys = PredicateText.completions(in: filled, at: caret + 2)
        XCTAssertEqual(keys?.words, ["$fd.type"])
    }

    /// A `SUBQUERY` variable's keys are its array's objects', so the editor checks `$fd.fd` as `event.exec.fds.fd`, and
    /// a Boolean one alone is compared with `YES`. Related events' variables start at the record.
    func testASubqueryVariablesKeysAreItsArrays() throws {
        let text = "SUBQUERY(event.authorization_judgement.results, $r, $r.granted).@count > 0 AND "
            + "SUBQUERY(correlated, $e, $e.process.pid > 0).@count > 0"
        let variables = PredicateText.tokens(in: text).filter { $0.kind == .variable && $0.text.contains(".") }
        XCTAssertEqual(variables.map { PredicateText.recordKeys(of: $0, in: text).keys.joined(separator: ".") },
                       ["event.authorization_judgement.results.granted", "process.pid"])
        XCTAssertEqual(variables.map { PredicateText.recordKeys(of: $0, in: text).base }, [3, 0])
        XCTAssertTrue(PredicateText.comparingBooleans(text).contains("$r.granted == YES)"))
        let fd = try XCTUnwrap(PredicateText.tokens(in: "SUBQUERY(event.exec.fds, $fd, $fd.pipeid == 1)").last {
            $0.kind == .variable
        })
        let record = PredicateText.recordKeys(of: fd, in: "SUBQUERY(event.exec.fds, $fd, $fd.pipeid == 1)")
        XCTAssertEqual(PredicateAudience.indicator.validKeyCount(of: record.keys) - record.base, 0)
    }

    /// Strings between `"`, `'` and backticks are skipped, a backslash escaping the character after it, and a
    /// predicate that ends inside one is refused before `NSPredicate`'s scanner, which ends the process on some, reads
    /// it.
    func testUnclosedStringsAreRefused() {
        var outside = ""
        let open = PredicateText.forEachUnquotedByte(in: #"a == "x\")" AND (b == 'y') OR `z`"#) {
            outside.unicodeScalars.append(Unicode.Scalar($0))
        }
        XCTAssertNil(open)
        XCTAssertEqual(outside, "a ==  AND (b == ) OR ")
        for text in [#"a == "x\"#, #"a == "x\""#, "a == 'x", "`a", #"es_event_type == "x"#] {
            XCTAssertTrue(PredicateText.endsInsideQuote(text), text)
            XCTAssertThrowsError(try StreamFilter.Predicate(text, for: .indicator), text)
        }
        XCTAssertFalse(PredicateText.endsInsideQuote(#"a == "x\\""#))
    }

    // MARK: SUBQUERY variables in one pass
    /// Each variable reads the last `SUBQUERY` before it that binds its name: the same name bound again later,
    /// through related events, has no array of objects.
    func testAVariableReadsTheLastBindingBeforeIt() {
        let text = "SUBQUERY(event.exec.fds, $a, $a.fd == 1).@count > 0 AND "
            + "SUBQUERY(process_group, $a, $a.process.pid == 1).@count > 0"
        let bindings = PredicateText.SubqueryBindings(in: text)
        let variables = PredicateText.tokens(in: text).filter { $0.kind == .variable && $0.text.contains(".") }
        XCTAssertEqual(variables.map { PredicateText.recordKeys(of: $0, bindings: bindings).keys },
                       [["event", "exec", "fds", "fd"], ["process", "pid"]])
        XCTAssertEqual(variables.map { PredicateText.recordKeys(of: $0, in: text).base }, [3, 0])
        XCTAssertNil(PredicateText.SubqueryBindings(in: #"a == "SUBQUERY(event.exec.fds, $b," AND $b.fd == 1"#)
            .collection(of: "b", before: 60))
    }

    /// A predicate as long as one may be, made of variables, reads its booleans in one pass over its text: each
    /// variable used to search the whole text before it again, which cost its length squared in the Security
    /// Extension's compile.
    func testManyVariablesReadInOnePass() {
        let text = "SUBQUERY(event.exec.fds, $a, " + String(repeating: "$a.fd == 1 OR ", count: 285) + "$a.fd == 1)"
            + ".@count > 0"
        XCTAssertLessThanOrEqual(text.utf16.count, StreamFilter.Predicate.maxLength)
        /// Five passes took 0.6 s before, and take about 5 ms.
        let start = Date()
        for _ in 0..<5 { XCTAssertEqual(PredicateText.comparingBooleans(text), text) }
        XCTAssertLessThan(Date().timeIntervalSince(start), 0.1)
    }
}
