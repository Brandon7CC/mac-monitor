//
//  IndicatorEngineShippedSetTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/16/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Is the set the shipped one
/// Pins when Mac Monitor reads its indicators as the ones Mac Monitor ships, which Restore Defaults is enabled by.
final class IndicatorEngineShippedSetTests: XCTestCase {
    /// A Mac whose indicators were never changed has the set the pack ships, whichever way each rule is spelled: the
    /// shipped ones carry the expanded predicate beside the form, and the ones read from the cache or a reply don't.
    func testAnUntouchedSetIsTheDefaultBeforeAnyReply() throws {
        let pack = try IndicatorPackCollectionTests.pack()
        XCTAssertNotNil(pack.indicators.first?.expandedRule)
        let cached = try JSONDecoder().decode([Indicator].self, from: JSONEncoder().encode(pack.indicators))
        XCTAssertNil(cached.first?.expandedRule)
        XCTAssertTrue(IndicatorEngine.matches(cached, shipped: pack.indicators))
        XCTAssertTrue(IndicatorEngine.matches(pack.indicators, shipped: pack.indicators))
        var spelledOut = cached
        spelledOut[0].rule = try XCTUnwrap(pack.indicators.first?.expandedRule)
        XCTAssertTrue(IndicatorEngine.matches(spelledOut, shipped: pack.indicators), "A conflict spells it out")
        var edited = cached
        edited[0].rule = .event(IndicatorPackCollectionTests.form + " AND process.executable.path != nil")
        XCTAssertFalse(IndicatorEngine.matches(edited, shipped: pack.indicators))
        var off = cached
        off[0].isEnabled.toggle()
        XCTAssertFalse(IndicatorEngine.matches(off, shipped: pack.indicators))
        XCTAssertFalse(IndicatorEngine.matches([], shipped: pack.indicators))
    }
}
