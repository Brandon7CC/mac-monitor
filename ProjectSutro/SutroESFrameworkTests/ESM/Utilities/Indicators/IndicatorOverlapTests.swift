//
//  IndicatorOverlapTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/11/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Overlap
/// Pins the line the indicator editor shows when an existing indicator already marks the events its preview matched:
/// which indicator, whose it is, and how many it marks, or nothing when none marks half of them.
final class IndicatorOverlapTests: XCTestCase {
    /// A shipped indicator, as the overlap meets it.
    let tool = Indicator(name: "Download tool", description: "", symbol: "globe", color: .blue,
                         predicate: "event.exec != nil", severity: .medium)
    /// Is an indicator the shipped one?
    var isShipped: (UUID) -> Bool { { [tool] id in id == tool.id } }

    /// - Parameters:
    ///   - marked: The indicators that mark each event checked.
    ///   - excluding: The edited indicator's identity.
    ///   - limit: The most events checked.
    /// - Returns: The overlap after counting them.
    func overlap(_ marked: [[Indicator]], excluding: UUID? = nil, limit: Int = 1_000) -> IndicatorOverlap {
        var overlap = IndicatorOverlap(excluding: excluding, limit: limit)
        marked.forEach { overlap.add($0) }
        return overlap
    }

    /// One shipped indicator marks every event: all of them, or it for one.
    func testAllMatchedByOneShippedIndicator() {
        let all = overlap(Array(repeating: [tool], count: 37)).hint(matched: 37, isShipped: isShipped)
        XCTAssertEqual(all, IndicatorOverlap.Hint(indicator: tool,
                                                  text: "Download tool, a shipped indicator, already marks all 37."))
        XCTAssertEqual(overlap([[tool]]).hint(matched: 1, isShipped: isShipped)?.text,
                       "Download tool, a shipped indicator, already marks it.")
    }

    /// Only the first events up to the limit are checked, and the line says so.
    func testACappedCheckSaysTheFirst() {
        var capped = overlap(Array(repeating: [tool], count: 1_200))
        XCTAssertEqual(capped.checked, 1_000)
        capped.add([tool])
        XCTAssertEqual(capped.checked, 1_000)
        XCTAssertEqual(capped.hint(matched: 1_500, isShipped: isShipped)?.text,
                       "Download tool, a shipped indicator, already marks all of the first 1,000.")
    }

    /// Half or more says how many of these. Fewer than half says nothing, and so do no checks.
    func testPartOfTheMatches() {
        let some = overlap(Array(repeating: [tool], count: 30) + Array(repeating: [], count: 7))
        XCTAssertEqual(some.hint(matched: 37, isShipped: isShipped)?.text,
                       "Download tool, a shipped indicator, already marks 30 of these 37.")
        let few = overlap(Array(repeating: [tool], count: 18) + Array(repeating: [], count: 19))
        XCTAssertNil(few.hint(matched: 37, isShipped: isShipped))
        XCTAssertNil(overlap([]).hint(matched: 0, isShipped: isShipped))
        XCTAssertNil(overlap([[], []]).hint(matched: 2, isShipped: isShipped))
    }

    /// The edited indicator never counts, even when it marks every event.
    func testTheEditedIndicatorIsNeverTheHint() {
        XCTAssertNil(overlap([[tool], [tool]], excluding: tool.id).hint(matched: 2, isShipped: isShipped))
        let mine = ownIndicator("Mine", "event.exec != nil")
        XCTAssertEqual(overlap([[tool, mine], [mine]], excluding: tool.id).hint(matched: 2, isShipped: isShipped)?
            .indicator, mine)
    }

    /// Equal counts go to the higher severity, then to the name first in Finder's order.
    func testTiesPickSeverityThenName() {
        let high = ownIndicator("Zed", "event.exec != nil", severity: .high)
        XCTAssertEqual(overlap([[tool, high]]).hint(matched: 1, isShipped: isShipped)?.indicator, high)
        let alpha = ownIndicator("Alpha 10", "event.exec != nil")
        let beta = ownIndicator("Alpha 9", "event.exec != nil")
        XCTAssertEqual(overlap([[alpha, beta]]).hint(matched: 1, isShipped: isShipped)?.indicator, beta)
    }

    /// Someone's own indicator is one of theirs.
    func testAnOwnIndicatorIsOneOfYours() {
        let mine = ownIndicator("Curl ran", "event.exec != nil")
        XCTAssertEqual(overlap([[mine], [mine]]).hint(matched: 2, isShipped: isShipped)?.text,
                       "Curl ran, one of yours, already marks all 2.")
    }
}
