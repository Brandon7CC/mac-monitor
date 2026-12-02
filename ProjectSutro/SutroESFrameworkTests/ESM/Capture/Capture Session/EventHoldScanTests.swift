//
//  EventHoldScanTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 11/25/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Closes held for their scan
/// Pins a written file's close held for its scan (``EventHold``): it waits, then leaves stamped again with what the
/// scan found, its hit listing the XProtect rule that matched (``IndicatorHit/matched``).
final class EventHoldScanTests: XCTestCase {
    /// A close stamped before its scan matches nothing. Once the scan comes it's stamped again, and its hit lists
    /// the rule the scan matched, which Event Facts' Indicators popover shows under Matched.
    func testAHeldCloseListsTheRuleItsScanMatched() throws {
        let rule = ownIndicator("XProtect rule matched", Self.yaraRulePredicate)
        let indicators = CompiledIndicators([rule])
        XCTAssertTrue(indicators.readsYaraScan)
        var close = try TraceImporter.message(from: try scannedRecord("ES_EVENT_TYPE_NOTIFY_CLOSE", scan: nil))
        var values = MessageValueCache()
        let steps = indicators.stamp(&close, values: &values, deferringSteps: true)
        XCTAssertEqual(close.indicators?.hits, [], "Not scanned yet")
        let emitted = EmittedEvents(), ticket = FileScanTicket()
        let hold = EventHold(eventClass: .file, upgrader: nil, maxWait: 5, emit: emitted.append)
        hold.hold(close, stampedWith: indicators, chains: nil, steps: steps, scan: ticket)
        XCTAssertTrue(emitted.all.isEmpty, "Held for its scan")
        ticket.deliver(Self.matchedScan)
        XCTAssertTrue(waitUntil { emitted.all.count == 1 })
        let sent = try JSONDecoder().decode(Message.self, from: try XCTUnwrap(emitted.all.first).json)
        XCTAssertEqual(sent.indicators?.hits.map(\.id), [rule.id])
        XCTAssertEqual(sent.indicators?.hits.first?.matched,
                       [IndicatorMatchedField(field: "event.close.yara_scan.rules", value: .string(Self.matchedRule))])
    }
}
