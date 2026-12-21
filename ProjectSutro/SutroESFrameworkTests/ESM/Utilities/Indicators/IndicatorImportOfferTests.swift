//
//  IndicatorImportOfferTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 11/8/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Offering a user's 3.0 indicators
/// Pins the one offer of a user's Mac Monitor 3.0 indicators to the Mac's set: only their own the Mac doesn't have,
/// edited shipped ones only with their own opt-in, never a shipped one they turned off or deleted, made once, and
/// their `findings` default never written.
final class IndicatorImportOfferTests: XCTestCase {
    /// Every exec.
    private static let exec = #"es_event_type == "ES_EVENT_TYPE_NOTIFY_EXEC""#

    /// - Parameter indicators: A user's 3.0 indicators.
    /// - Returns: Their `findings` default, as Mac Monitor 3.0 saved it.
    /// - Throws: A failure when they can't be encoded.
    private func legacy(_ indicators: [Indicator]) throws -> Data {
        try XCTUnwrap(SavedIndicators(indicators).encoded())
    }

    /// Only the user's own indicators are offered, and only those the Mac doesn't have, such as one another user
    /// already imported. An import is an add.
    func testOnlyAddedIndicatorsAreOffered() throws {
        let first = ownIndicator("First", Self.exec), second = ownIndicator("Second", Self.exec, severity: .high)
        let data = try legacy(Indicator.listedDefaults + [first, second])
        let offer = try XCTUnwrap(IndicatorImportOffer(legacy: data, mac: Indicator.listedDefaults + [second]))
        XCTAssertEqual(offer.added, [first])
        XCTAssertEqual(offer.edited, [])
        XCTAssertEqual(offer.request(replacingEdited: true), IndicatorRequest(.add, indicators: [first]))
        XCTAssertNil(IndicatorImportOffer(legacy: try legacy(Indicator.listedDefaults), mac: Indicator.listedDefaults))
        XCTAssertNil(IndicatorImportOffer(legacy: nil, mac: Indicator.listedDefaults))
        XCTAssertNil(IndicatorImportOffer(legacy: Data("not findings".utf8), mac: Indicator.listedDefaults))
    }

    /// A 3.0 indicator the Security Extension can't run, such as one that names no event type, which Mac Monitor 3.0
    /// matched itself, isn't offered: it's listed as left out. With nothing else to import, the offer still says so.
    func testIndicatorsThatCantRunAreLeftOut() throws {
        let runs = ownIndicator("Runs", Self.exec)
        let untyped = ownIndicator("Untyped", #"process.executable.name == "curl""#)
        var edited = Indicator.listedDefaults
        edited[0].rule = .event("process.pid > 1")
        let offer = try XCTUnwrap(IndicatorImportOffer(legacy: try legacy(edited + [runs, untyped]),
                                                       mac: Indicator.listedDefaults))
        XCTAssertEqual(offer.added, [runs])
        XCTAssertEqual(offer.edited, [])
        XCTAssertEqual(offer.leftOut.map(\.id), [untyped.id, edited[0].id])
        XCTAssertEqual(offer.request(replacingEdited: true), IndicatorRequest(.add, indicators: [runs]))
        let only = try XCTUnwrap(IndicatorImportOffer(legacy: try legacy(Indicator.listedDefaults + [untyped]),
                                                      mac: Indicator.listedDefaults))
        XCTAssertEqual(only.added, [])
        XCTAssertEqual(only.leftOut, [untyped])
    }

    /// A shipped indicator the user edited is offered on its own, and imported only when they opt in. It keeps the
    /// Mac's on or off and view switches, and isn't offered once the Mac has the same indicator.
    func testEditedIndicatorsNeedTheirOwnOptIn() throws {
        let own = ownIndicator("Mine", Self.exec)
        var edited = Indicator.listedDefaults
        edited[0].rule = .event(edited[0].predicate! + " AND process.pid > 1")
        edited[0].isEnabled = true
        edited[0].tableMarks = []
        var mac = Indicator.listedDefaults
        mac[0].isEnabled = false
        let offer = try XCTUnwrap(IndicatorImportOffer(legacy: try legacy(edited + [own]), mac: mac))
        XCTAssertEqual(offer.added, [own])
        XCTAssertEqual(offer.edited.map(\.id), [edited[0].id])
        XCTAssertEqual(offer.edited.first?.predicate, edited[0].predicate)
        XCTAssertEqual(offer.edited.first?.isEnabled, false, "The Mac's")
        XCTAssertEqual(offer.edited.first?.views, mac[0].views, "The Mac's")
        XCTAssertEqual(offer.request(replacingEdited: false).indicators, [own])
        XCTAssertEqual(offer.request(replacingEdited: true).indicators.map(\.id), [own.id, edited[0].id])

        var imported = mac
        imported[0].rule = edited[0].rule
        XCTAssertNil(IndicatorImportOffer(legacy: try legacy(edited), mac: imported), "Already the Mac's")
    }

    /// A shipped indicator the user turned off, moved in the tables or deleted is never offered, and importing the
    /// rest through the Security Extension leaves it as the Mac has it.
    func testDisablesAndDeletionsAreNeverCarried() throws {
        var changed = Indicator.listedDefaults
        changed[0].isEnabled = false
        changed[1].tableMarks = []
        changed.remove(at: 2)
        XCTAssertNil(IndicatorImportOffer(legacy: try legacy(changed), mac: Indicator.listedDefaults))

        let own = ownIndicator("Mine", Self.exec)
        let offer = try XCTUnwrap(IndicatorImportOffer(legacy: try legacy(changed + [own]), mac: Indicator.listedDefaults))
        let set = try makeSavedIndicatorSet()
        set.load()
        XCTAssertEqual(set.send(offer.request(replacingEdited: true)).status, .ok)
        let after = set.send(IndicatorRequest(.list)).indicators
        XCTAssertEqual(after, Indicator.listedDefaults + [own])
    }

    /// The offer is made until it's taken or declined, and the user's `findings` default is only ever read.
    func testItIsOfferedOnceAndTheirDefaultIsUntouched() throws {
        let defaults = makeDefaults()
        XCTAssertNil(IndicatorImportOffer.pending(in: defaults, mac: Indicator.listedDefaults))
        let data = try legacy(Indicator.listedDefaults + [ownIndicator("Mine", Self.exec)])
        defaults.set(data, forKey: IndicatorImportOffer.legacyKey)
        XCTAssertEqual(IndicatorImportOffer.pending(in: defaults, mac: Indicator.listedDefaults)?.added.map(\.name), ["Mine"])
        IndicatorImportOffer.markOffered(in: defaults)
        XCTAssertNil(IndicatorImportOffer.pending(in: defaults, mac: Indicator.listedDefaults))
        XCTAssertEqual(defaults.data(forKey: IndicatorImportOffer.legacyKey), data)
    }
}
