//
//  IndicatorRequestTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 11/8/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Indicator requests and replies
/// Pins the JSON Mac Monitor, `macmonitor` and the Security Extension exchange about the Mac's indicator set: round
/// trips with every severity, strict requests, and what an older or newer peer makes of the other's messages.
final class IndicatorRequestTests: XCTestCase {
    /// Requests and a reply read back as they were written, severities included.
    func testRequestsAndRepliesRoundTrip() throws {
        let high = ownIndicator("High", #"es_event_type == "ES_EVENT_TYPE_NOTIFY_EXEC""#, severity: .high)
        let low = ownIndicator("Low", #"es_event_type == "ES_EVENT_TYPE_NOTIFY_OPEN""#, severity: .low)
        let requests = [IndicatorRequest(.list), IndicatorRequest(.add, indicators: [high, low]),
                        IndicatorRequest(.remove, ids: [high.id]),
                        IndicatorRequest(.setEnabled, ids: [low.id], enabled: false),
                        IndicatorRequest(.replace, indicators: Indicator.listedDefaults),
                        IndicatorRequest(.update, indicators: [high], fields: [.predicate, .severity]),
                        IndicatorRequest(.checkPack, pack: Data([0, 1, 2, 255])),
                        IndicatorRequest(.installPack, pack: Data("a pack's file".utf8)),
                        IndicatorRequest(.installPack), IndicatorRequest(.setPackMode, mode: .automatic)]
        for request in requests {
            XCTAssertEqual(try IndicatorRequest.decode(request.encoded()), request, request.operation.rawValue)
        }
        let reply = IndicatorReply(status: .refused, changed: true, indicators: [high, low],
                                   problems: [IndicatorReply.Problem(id: low.id, reason: "No.")],
                                   failure: "Refused.", notice: "Read-only.", access: .list, readOnly: true,
                                   pack: IndicatorPackStatus(sequence: 7, source: .installed, published: "2026",
                                                             commit: "abc", linked: 3, needsNewer: 1),
                                   baseline: [high])
        let read = try XCTUnwrap(IndicatorReply.decode(reply.encoded()))
        XCTAssertEqual(read, reply)
        XCTAssertEqual(read.indicators.map(\.severity), [.high, .low])
        XCTAssertTrue(read.readOnly)
        XCTAssertEqual(read.shipped, [high.id: high])
    }

    /// A pack's file of 4 MiB, the largest the Security Extension reads, fits in a request.
    func testAPackOfTheLargestSizeFitsInARequest() throws {
        let file = Data(repeating: 0xA5, count: IndicatorLimits.maxFileBytes)
        let request = IndicatorRequest(.installPack, pack: file)
        XCTAssertLessThanOrEqual(request.encoded().count, IndicatorRequest.maximumSize)
        XCTAssertEqual(try IndicatorRequest.decode(request.encoded()).pack, file)
    }

    /// A reply missing everything but its version and status still reads, writable when it doesn't say. An unknown
    /// status reads as unsupported, an unknown access as none, and an indicator or problem that doesn't read is left
    /// out, the rest kept.
    func testRepliesReadForward() throws {
        var bare = IndicatorReply(status: .ok, indicators: [])
        bare.engine = nil
        XCTAssertEqual(IndicatorReply.decode(Data(#"{"version": 1, "status": "ok"}"#.utf8)), bare)
        XCTAssertNil(IndicatorReply.decode(Data(#"{"status": "ok"}"#.utf8)))
        let newer = Data("""
            {"version": 2, "status": "renamed", "access": "guest", "extra": 1,
             "indicators": [{"name": "Kept", "predicate": "TRUEPREDICATE"},
                            {"name": "Sequence", "predicate": "TRUEPREDICATE", "kind": "sequence"}, 7],
             "problems": [{"id": "\(UUID().uuidString)", "reason": "Why."}, {"reason": "No identity."}]}
            """.utf8)
        let read = try XCTUnwrap(IndicatorReply.decode(newer))
        XCTAssertEqual(read.status, .unsupported)
        XCTAssertNil(read.access)
        XCTAssertFalse(read.readOnly)
        XCTAssertEqual(read.indicators.map(\.name), ["Kept"])
        XCTAssertEqual(read.problems.map(\.reason), ["Why."])
        XCTAssertNil(read.pack)
        XCTAssertNil(read.baseline)
        XCTAssertEqual(read.shipped, CompiledIndicators.shippedDefaults, "An older one's are this build's")

        let later = Data("""
            {"version": 1, "status": "ok", "pack": {"sequence": 4, "source": "mirrored", "linked": 1, "needsNewer": 0},
             "baseline": [{"name": "Kept", "predicate": "TRUEPREDICATE"}, 7]}
            """.utf8)
        let packed = try XCTUnwrap(IndicatorReply.decode(later))
        XCTAssertNil(packed.pack, "A source this build doesn't know is no status")
        XCTAssertEqual(packed.baseline?.map(\.name), ["Kept"])
        let moded = Data(#"{"version": 1, "status": "unreachable", "pack": {"sequence": 4, "source": "linked", "#.utf8)
            + Data(#""mode": "nightly", "available": 5, "extra": true}}"#.utf8)
        let unreached = try XCTUnwrap(IndicatorReply.decode(moded))
        XCTAssertEqual(unreached.status, .unreachable)
        XCTAssertEqual(unreached.pack, IndicatorPackStatus(sequence: 4, source: .linked, available: 5),
                       "A mode this build doesn't know is left out")
        let unknown = thrown(XPCRequestError.self) {
            try IndicatorRequest.decode(Data(#"{"version": 1, "operation": "setPackMode", "mode": "nightly"}"#.utf8))
        }
        XCTAssertEqual(unknown, .unsupported("This Security Extension doesn't know the mode “nightly”."))
    }

    /// Every reply says this build's engine, and a caller reads which kinds of rule the Security Extension runs from
    /// it, and whether it keeps collections. One that doesn't say is older than 3.4: 3.2 or 3.3 when it sends its
    /// shipped indicators, which run sequences but no thresholds, and 3.1 when it doesn't, which runs neither. Neither
    /// keeps collections. An engine that doesn't read is none.
    func testTheEngineSaysWhichKindsRun() throws {
        let reply = IndicatorReply(status: .ok, indicators: [], baseline: [])
        XCTAssertEqual(try XCTUnwrap(IndicatorReply.decode(reply.encoded())).engine, Indicator.engineVersion)
        XCTAssertTrue(String(decoding: reply.encoded(), as: UTF8.self).contains(#""engine":"3.4.0""#))
        XCTAssertEqual(Indicator.Rule.Kind.allCases.filter(reply.runs), Indicator.Rule.Kind.allCases)
        XCTAssertTrue(reply.runsCollections)
        let older = [(#""baseline": []"#, [Indicator.Rule.Kind.event, .sequence], ReleaseVersion(3, 2, 0)),
                     (#""extra": 1"#, [.event], ReleaseVersion(3, 1, 0)),
                     (#""baseline": [], "engine": 3.4"#, [.event, .sequence], ReleaseVersion(3, 2, 0)),
                     (#""engine": "3.5.0""#, Indicator.Rule.Kind.allCases, ReleaseVersion(3, 5, 0))]
        for (fields, kinds, release) in older {
            let read = try XCTUnwrap(IndicatorReply.decode(Data(#"{"version": 1, "status": "ok", \#(fields)}"#.utf8)))
            XCTAssertEqual(Indicator.Rule.Kind.allCases.filter(read.runs), kinds, fields)
            XCTAssertEqual(read.engineRelease, release, fields)
            XCTAssertEqual(read.runsCollections, release >= ReleaseVersion(3, 4, 0), fields)
        }
    }

    /// A newer version, an unknown operation or an unknown field is unsupported, not invalid. Missing indicators,
    /// identities and fields mean none. A Security Extension whose operations stop before `update` answers one as
    /// unsupported too, so `macmonitor` and Settings say to update it.
    func testNewerRequestsAreUnsupported() throws {
        let texts = [#"{"version": 2, "operation": "list"}"#, #"{"version": 1, "operation": "sequence"}"#,
                     #"{"version": 1, "operation": "update", "fields": ["severity", "weight"]}"#]
        for text in texts {
            let error = thrown(XPCRequestError.self) { try IndicatorRequest.decode(Data(text.utf8)) }
            XCTAssertEqual(error?.status(as: IndicatorReply.Status.self), .unsupported, text)
        }
        let field = thrown(XPCRequestError.self) { try IndicatorRequest.decode(Data(texts[2].utf8)) }
        XCTAssertEqual(field?.description, "This Security Extension doesn't know the field “weight”.")
        let bare = Data(#"{"version": 1, "operation": "remove"}"#.utf8)
        XCTAssertEqual(try IndicatorRequest.decode(bare), IndicatorRequest(.remove))

        let update = IndicatorRequest(.update, indicators: [Indicator.listedDefaults[0]], fields: [.severity]).encoded()
        XCTAssertThrowsError(try JSONDecoder().decode(RequestBeforeUpdate.self, from: update)) {
            XCTAssertEqual(($0 as? XPCRequestError)?.status(as: IndicatorReply.Status.self), .unsupported)
        }
        XCTAssertNoThrow(try JSONDecoder().decode(RequestBeforeUpdate.self, from: IndicatorRequest(.add).encoded()))
    }

    /// A request as a Security Extension whose operations stop before `update` reads one.
    private struct RequestBeforeUpdate: Decodable {
        /// The operations before `update`.
        enum Operation: String { case list, add, remove, setEnabled, replace }

        /// The keys it reads first.
        enum CodingKeys: String, CodingKey { case version, operation }

        /// - Parameter decoder: The decoder.
        /// - Throws: ``XPCRequestError`` for an operation it doesn't know.
        init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            let _: (Int, Operation) = try IndicatorRequest.header(of: container, version: .version, name: .operation)
        }
    }

    /// A collection change reads back as written, the collections, the name and whether to replace included, and
    /// says each only when it's given. A request without them has none, to remove nothing and replace nothing. It
    /// stays version 1.
    func testCollectionRequestsRoundTrip() throws {
        let user = collectionUser("Runs from a launch folder")
        let requests = [IndicatorRequest(.setCollections, indicators: [user], collections: [launchFolders()]),
                        IndicatorRequest(.setCollections, collections: [launchFolders(), programNames()],
                                         replacesCollections: true),
                        IndicatorRequest(.removeCollection, collection: "launch_folders")]
        for request in requests {
            XCTAssertEqual(try IndicatorRequest.decode(request.encoded()), request, request.operation.rawValue)
        }
        let set = try jsonObject(requests[1].encoded())
        XCTAssertEqual(set["version"] as? Int, 1)
        XCTAssertEqual(set["operation"] as? String, "setCollections")
        XCTAssertEqual(set["replacesCollections"] as? Bool, true)
        XCTAssertEqual((set["collections"] as? [[String: Any]])?.map { $0["name"] as? String },
                       ["launch_folders", "programs"])
        XCTAssertEqual(try jsonObject(requests[2].encoded())["collection"] as? String, "launch_folders")

        let bare = try IndicatorRequest.decode(Data(#"{"version": 1, "operation": "setCollections"}"#.utf8))
        XCTAssertEqual(bare, IndicatorRequest(.setCollections))
        XCTAssertEqual(bare.collections, [])
        XCTAssertNil(bare.collection)
        XCTAssertFalse(bare.replacesCollections)
    }

    /// A collection the Security Extension can't decode, such as one with an entry kind, a `holds` or a key it
    /// doesn't know, a value that isn't a string, or no name, makes the request invalid, as an indicator that doesn't
    /// decode does. One with a newer build's key isn't taken without it.
    func testACollectionThatDoesntDecodeIsInvalid() {
        let bodies = [#"{"name": "x", "entries": [{"kind": "glob", "value": "*"}]}"#,
                      #"{"name": "x", "entries": [{"kind": "literal", "value": 3}]}"#,
                      #"{"entries": []}"#, #"{"name": "x", "holds": "registryKeys", "entries": []}"#,
                      #"{"name": "x", "imports": ["y"], "entries": [{"kind": "literal", "value": "a"}]}"#,
                      #"{"name": "x", "entries": [{"kind": "literal", "value": "a", "negated": true}]}"#]
        for body in bodies {
            let text = #"{"version": 1, "operation": "setCollections", "collections": [\#(body)]}"#
            let error = thrown(XPCRequestError.self) { try IndicatorRequest.decode(Data(text.utf8)) }
            XCTAssertEqual(error?.status(as: IndicatorReply.Status.self), .invalid, body)
            XCTAssertTrue(error?.description.contains("collections.0") == true, error?.description ?? body)
        }
    }

    /// A reply carries the Mac's collections, and reads back with them. One from a Security Extension older than
    /// 3.4 has none, which reads as `nil`, and a collection that doesn't read is left out, the rest kept.
    func testRepliesCarryCollections() throws {
        let reply = IndicatorReply(status: .ok, indicators: [], collections: [launchFolders(), programNames()])
        XCTAssertEqual(IndicatorReply.decode(reply.encoded())?.collections, [launchFolders(), programNames()])
        XCTAssertNil(try XCTUnwrap(IndicatorReply.decode(Data(#"{"version": 1, "status": "ok"}"#.utf8))).collections)
        XCTAssertFalse(String(decoding: IndicatorReply(status: .ok, indicators: []).encoded(), as: UTF8.self)
            .contains("collections"))
        let newer = Data(#"""
            {"version": 1, "status": "ok", "collections": [
              {"name": "kept", "entries": [{"kind": "literal", "value": "x"}]},
              {"name": "newer", "entries": [{"kind": "glob", "value": "*"}]}, 7]}
            """#.utf8)
        XCTAssertEqual(IndicatorReply.decode(newer)?.collections?.map(\.name), ["kept"])
        let odd = try XCTUnwrap(IndicatorReply.decode(Data(#"{"version": 1, "status": "ok", "collections": 7}"#.utf8)))
        XCTAssertNil(odd.collections)
    }

    /// A Security Extension older than 3.4 knows neither collection change, and answers each as unsupported, so
    /// Mac Monitor and `macmonitor` say to update it. It reads every request it knows as before.
    func testAnOlderExtensionAnswersCollectionChangesUnsupported() throws {
        for request in [IndicatorRequest(.setCollections, collections: [launchFolders()]),
                        IndicatorRequest(.removeCollection, collection: "launch_folders")] {
            XCTAssertThrowsError(try JSONDecoder().decode(RequestBeforeCollections.self, from: request.encoded())) {
                XCTAssertEqual(($0 as? XPCRequestError)?.status(as: IndicatorReply.Status.self), .unsupported)
            }
        }
        for operation in RequestBeforeCollections.Operation.allCases {
            let request = IndicatorRequest(try XCTUnwrap(IndicatorRequest.Operation(rawValue: operation.rawValue)))
            XCTAssertNoThrow(try JSONDecoder().decode(RequestBeforeCollections.self, from: request.encoded()))
        }
    }

    /// A request as a Security Extension older than 3.4, whose operations are 3.3's, reads one.
    private struct RequestBeforeCollections: Decodable {
        /// 3.3's operations.
        enum Operation: String, CaseIterable {
            case list, add, remove, setEnabled, replace, reset, update, checkPack, installPack, setPackMode
        }

        /// The keys it reads first.
        enum CodingKeys: String, CodingKey { case version, operation }

        /// - Parameter decoder: The decoder.
        /// - Throws: ``XPCRequestError`` for an operation it doesn't know.
        init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            let _: (Int, Operation) = try IndicatorRequest.header(of: container, version: .version, name: .operation)
        }
    }

    /// Text that isn't a request, a version below 1, and an indicator that doesn't decode (a field past its cap,
    /// another kind of rule, no predicate), are invalid, and say where.
    func testInvalidRequests() {
        let longName = String(repeating: "n", count: Indicator.Limits.name + 1)
        let texts: [String] = [
            "nope", #"{"operation": "list"}"#, #"{"version": 0, "operation": "list"}"#,
            #"{"version": 1, "operation": "add", "indicators": [{"name": "LONG", "predicate": "TRUEPREDICATE"}]}"#,
            #"{"version": 1, "operation": "add", "indicators": [{"name": "S", "predicate": "1 == 1", "kind": "seq"}]}"#,
            #"{"version": 1, "operation": "replace", "indicators": [{"name": "N"}]}"#,
        ]
        let requests: [Data] = texts.map { Data($0.replacingOccurrences(of: "LONG", with: longName).utf8) }
        for data in requests {
            let error = thrown(XPCRequestError.self) { try IndicatorRequest.decode(data) }
            XCTAssertEqual(error?.status(as: IndicatorReply.Status.self), .invalid)
        }
        let capped = thrown(XPCRequestError.self) { try IndicatorRequest.decode(requests[3]) }
        XCTAssertTrue(capped?.description.contains("indicators.0") == true, capped?.description ?? "")
        XCTAssertTrue(capped?.description.contains("\(Indicator.Limits.name) characters") == true)
        let missing = thrown(XPCRequestError.self) { try IndicatorRequest.decode(requests[5]) }
        XCTAssertTrue(missing?.description.contains("“indicators.0.predicate” is missing") == true,
                      missing?.description ?? "")
    }

    /// A request of every operation, `update` included, padded with spaces to exactly 6 MiB, reads. One byte more is
    /// too large, though it's still the same request.
    func testTheSizeLimitIsExact() {
        let mine = ownIndicator("Mine", #"es_event_type == "ES_EVENT_TYPE_NOTIFY_EXEC""#, severity: .high)
        assertSizeLimit(IndicatorRequest.Operation.allCases.map { operation in
            IndicatorRequest(operation, indicators: [mine], ids: [mine.id], enabled: true, fields: [.severity])
        }, refusal: "The request is larger than 6 MiB.")
    }
}
