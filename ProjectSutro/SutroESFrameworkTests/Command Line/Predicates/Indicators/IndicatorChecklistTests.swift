//
//  IndicatorChecklistTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/16/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Indicator checklist
/// Pins what the Filters sheet's Any indicator card lists while it's on: the indicators it filters by in a group for
/// each tactic, which are checked, and which groups are open. Unchecking an indicator takes its events out of the
/// filter's predicate, and the filter forgets what was unchecked when it's switched off.
final class IndicatorChecklistTests: XCTestCase {
    private let persistence = Indicator(name: "Launch agent written", description: "", symbol: "star", color: .red,
                                        predicate: "event_type < 0", tactic: .persistence, technique: "T1543.001")
    private let persistenceTwo = Indicator(name: "Login item added", description: "", symbol: "star", color: .red,
                                           predicate: "event_type < 0", tactic: .persistence, technique: "T1547.015")
    private let execution = Indicator(name: "Script run from a temporary folder", description: "", symbol: "star",
                                      color: .red, predicate: "event_type < 0", tactic: .execution,
                                      technique: "T1059.004")
    private let untagged = Indicator(name: "Unlabeled", description: "", symbol: "star", color: .red,
                                     predicate: "event_type < 0")
    /// Every indicator, listed out of ATT&CK's order.
    private var offered: [Indicator] { [persistence, persistenceTwo, untagged, execution] }

    /// - Parameters:
    ///   - offered: The indicators offered.
    ///   - filter: The filter it's switched from.
    /// - Returns: The filter, on.
    private func on(_ offered: [Indicator]? = nil,
                    from filter: IndicatorFilter = IndicatorFilter()) -> IndicatorFilter {
        filter.switched(true, offered: offered ?? self.offered, for: .search)
    }

    /// - Parameters:
    ///   - indicators: The indicators.
    ///   - isChecked: Are they checked?
    ///   - filter: The filter to change.
    ///   - offered: The indicators offered.
    /// - Returns: The filter with them checked or unchecked.
    private func checking(_ indicators: [Indicator], _ isChecked: Bool, _ filter: IndicatorFilter,
                          offered: [Indicator]? = nil) -> IndicatorFilter {
        filter.checking(indicators.map(\.id), isChecked, offered: offered ?? self.offered, for: .search)
    }

    /// - Parameter indicators: The indicators to list.
    /// - Returns: The predicate that lists their identities.
    private func listing(_ indicators: [Indicator]) -> StreamFilter.Predicate? {
        .listing(indicators.map(\.id), for: .search)
    }

    // MARK: Grouping

    /// The groups follow ATT&CK's tactic order, the indicators with no tactic come last, and an indicator is listed
    /// by its name and technique, every one checked to start.
    func testGroupsFollowTacticOrderAndEveryIndicatorStartsChecked() throws {
        let list = on().checklist(offered: offered)
        XCTAssertEqual(list.groups.map(\.title), ["Execution", "Persistence", "No Tactic"])
        XCTAssertEqual(list.groups.map(\.id), ["execution", "persistence", "none"])
        XCTAssertEqual(list.groups[1].rows.map(\.name), ["Launch agent written", "Login item added"])
        XCTAssertEqual(list.groups[1].rows.map(\.technique), ["T1543.001", "T1547.015"])
        XCTAssertNil(list.groups[2].rows[0].technique)
        XCTAssertTrue(list.rows.allSatisfy(\.isChecked))
        XCTAssertEqual(list.checkedCount, 4)
        XCTAssertEqual(list.totalCount, 4)
    }

    /// The list is the indicators the filter filters by: those that mark the tables.
    func testListsOnlyIndicatorsThatMarkTheTables() {
        var unmarked = untagged
        unmarked.tableMarks = []
        let list = on().checklist(offered: [persistence, unmarked])
        XCTAssertEqual(list.rows.map(\.id), [persistence.id])
        XCTAssertEqual(on().checklist(offered: []).groups, [])
    }

    /// A group's checkbox is on when all its indicators are checked, mixed when some are, and off when none is, and
    /// its count says how many.
    func testATacticsStateIsMixedWhenOnlySomeAreChecked() throws {
        var filter = on()
        func group(_ id: String) throws -> IndicatorChecklist.Group {
            try XCTUnwrap(filter.checklist(offered: offered).groups.first { $0.id == id })
        }
        XCTAssertEqual(try group("persistence").state, .on)
        XCTAssertEqual(try group("persistence").summary, "2 of 2")
        filter = checking([persistenceTwo], false, filter)
        XCTAssertEqual(try group("persistence").state, .mixed)
        XCTAssertEqual(try group("persistence").summary, "1 of 2")
        XCTAssertEqual(try group("execution").state, .on, "Another tactic's is unchanged")
        filter = checking([persistence], false, filter)
        XCTAssertEqual(try group("persistence").state, .off)
        XCTAssertEqual(try group("persistence").summary, "0 of 2")
    }

    /// Clicking a group's checkbox unchecks every indicator when all are checked, and checks every one otherwise.
    func testClickingATacticChecksOrUnchecksAllOfIt() throws {
        var filter = on()
        func group() throws -> IndicatorChecklist.Group {
            try XCTUnwrap(filter.checklist(offered: offered).groups.first { $0.id == "persistence" })
        }
        func click() throws {
            let clicked = try group()
            filter = filter.checking(clicked.ids, clicked.isCheckedByClick, offered: offered, for: .search)
        }
        XCTAssertFalse(try group().isCheckedByClick, "All checked")
        try click()
        XCTAssertEqual(try group().state, .off)
        XCTAssertTrue(try group().isCheckedByClick, "None checked")
        try click()
        XCTAssertEqual(try group().state, .on)
        filter = checking([persistence], false, filter)
        XCTAssertEqual(try group().state, .mixed)
        XCTAssertTrue(try group().isCheckedByClick, "Some checked")
        try click()
        XCTAssertEqual(try group().state, .on)
        XCTAssertEqual(filter, on())
    }

    // MARK: Predicate

    /// With nothing unchecked the predicate is Any indicator's, so it covers every indicator that marks the tables.
    func testEverythingCheckedIsAnyIndicator() throws {
        let filter = on()
        XCTAssertTrue(filter.unchecked.isEmpty)
        XCTAssertEqual(filter.predicate, IndicatorSelection.any.predicate(offered: offered, for: .search))
        XCTAssertEqual(filter.filtering, IndicatorFilter.name)
    }

    /// Unchecking an indicator takes it out of the predicate, and only it.
    func testPredicateCoversOnlyCheckedIndicators() throws {
        let filter = checking([persistenceTwo, untagged], false, on())
        XCTAssertEqual(filter.predicate, listing([persistence, execution]))
        let source = try XCTUnwrap(filter.predicate?.source)
        XCTAssertFalse(source.contains(persistenceTwo.id.uuidString))
        XCTAssertFalse(source.contains(untagged.id.uuidString))
        XCTAssertEqual(filter.unchecked, [persistenceTwo.id, untagged.id])
        XCTAssertEqual(filter.filtering, IndicatorFilter.name)
        XCTAssertFalse(filter.isDropped)
    }

    /// Checking an indicator again puts it back, and the filter is as it was.
    func testUncheckingAndRecheckingAnIndicator() {
        let all = on()
        let one = checking([execution], false, all)
        XCTAssertNotEqual(one, all)
        XCTAssertEqual(one.predicate, listing([persistence, persistenceTwo, untagged]))
        let again = checking([execution], true, one)
        XCTAssertEqual(again, all)
        XCTAssertEqual(again.predicate, all.predicate)
    }

    /// An identity the filter doesn't filter by changes nothing, and a filter that's off stays off.
    func testCheckingWhatIsNotListedOrWhileOffChangesNothing() {
        let all = on()
        XCTAssertEqual(all.checking([UUID()], false, offered: offered, for: .search), all)
        let off = IndicatorFilter()
        XCTAssertEqual(checking([persistence], false, off), off)
        XCTAssertTrue(checking([persistence], false, off).unchecked.isEmpty)
    }

    /// What's unchecked stays while the filter stays on and is read again, as it is when the indicators change.
    func testUncheckedIsKeptWhileOn() {
        let some = checking([persistence], false, on())
        let again = on(from: some)
        XCTAssertEqual(again, some)
        XCTAssertEqual(again.unchecked, [persistence.id])
    }

    /// An indicator offered later starts checked, whatever else is unchecked.
    func testAnIndicatorOfferedLaterStartsChecked() throws {
        let later = Indicator(name: "Later", description: "", symbol: "star", color: .red,
                              predicate: "event_type < 0", tactic: .discovery, technique: "T1082")
        let some = checking([persistence], false, on([persistence, execution]), offered: [persistence, execution])
        let more = on([persistence, execution, later], from: some)
        XCTAssertEqual(more.unchecked, [persistence.id])
        XCTAssertEqual(more.predicate, listing([execution, later]))
        let row = try XCTUnwrap(more.checklist(offered: [persistence, execution, later]).rows.first {
            $0.id == later.id
        })
        XCTAssertTrue(row.isChecked)
    }

    /// What's unchecked survives while the filter stays on, whatever the indicators offered are at that moment: an
    /// indicator turned off in Settings, or none offered while the Security Extension reconnects, is still unchecked
    /// when it's offered again. A filter switched off forgets it.
    func testUncheckedSurvivesTheOfferedListChangingWhileOn() {
        let some = checking([persistence], false, on())
        let cases: [(String, [Indicator])] = [
            ("one turned off", [persistenceTwo, untagged, execution]),
            ("none offered", []),
            ("fewer offered", [execution]),
        ]
        for (label, changed) in cases {
            let refreshed = on(changed, from: some)
            XCTAssertEqual(refreshed.unchecked, [persistence.id], label)
            let back = on(from: refreshed)
            XCTAssertEqual(back, some, label)
            XCTAssertEqual(back.checklist(offered: offered).checkedCount, 3, label)
            XCTAssertFalse(back.checklist(offered: offered).rows.first { $0.id == persistence.id }?.isChecked ?? true,
                           label)
        }
        XCTAssertEqual(on([persistenceTwo], from: some).predicate, listing([persistenceTwo]))
        XCTAssertTrue(some.switched(false, offered: offered, for: .search).unchecked.isEmpty)
        XCTAssertEqual(on(from: some.switched(false, offered: offered, for: .search)), on())
    }

    /// The header status and the editor's footer name the filter as the card's chip does: Any indicator when all are
    /// checked, how many are when some aren't, and nothing when it's off or dropped.
    func testStatusNameFollowsWhatIsChecked() {
        XCTAssertNil(IndicatorFilter().filtering(offered: offered))
        XCTAssertEqual(on().filtering(offered: offered), "Any indicator")
        let some = checking([persistence, execution], false, on())
        XCTAssertEqual(some.filtering(offered: offered), "2 of 4 indicators")
        XCTAssertEqual(checking(offered, false, on()).filtering(offered: offered), "0 of 4 indicators")
        XCTAssertNil(on([]).filtering(offered: []))
    }

    // MARK: Nothing checked

    /// With every indicator unchecked the filter shows nothing: it's still a filter, its predicate matches no
    /// indicator, and the card says so, unlike the dropped filter, which filters nothing.
    func testAllUncheckedShowsNothing() throws {
        let none = checking(offered, false, on())
        XCTAssertEqual(none.unchecked.count, 4)
        XCTAssertFalse(none.isDropped)
        XCTAssertTrue(none.showsNothing(offered: offered))
        XCTAssertEqual(none.filtering, IndicatorFilter.name)
        let source = try XCTUnwrap(none.predicate?.source)
        for indicator in offered { XCTAssertFalse(source.contains(indicator.id.uuidString)) }
        XCTAssertEqual(none.summary(offered: offered), "Shows nothing")
        XCTAssertEqual(none.about(offered: offered),
                       "Every indicator is unchecked, so no event shows. Check one, or switch it off")
        XCTAssertTrue(none.checklist(offered: offered).groups.allSatisfy { $0.state == .off })
        XCTAssertFalse(on().showsNothing(offered: offered))
        let one = checking([execution], true, none)
        XCTAssertFalse(one.showsNothing(offered: offered))
        XCTAssertEqual(one.predicate, listing([execution]))
    }

    // MARK: Switching off

    /// Switching off forgets what was unchecked, and switching on again starts with everything checked.
    func testSwitchingOffResetsWhatWasUnchecked() {
        let some = checking([persistence, execution], false, on())
        let off = some.switched(false, offered: offered, for: .search)
        XCTAssertEqual(off, IndicatorFilter())
        XCTAssertTrue(off.unchecked.isEmpty)
        let back = on(from: off)
        XCTAssertEqual(back, on())
        XCTAssertTrue(back.unchecked.isEmpty)
        XCTAssertEqual(back.predicate, IndicatorSelection.any.predicate(offered: offered, for: .search))
    }

    /// A filter that's dropped for want of indicators has nothing unchecked.
    func testADroppedFilterHasNothingUnchecked() {
        let dropped = on([])
        XCTAssertTrue(dropped.isDropped)
        XCTAssertTrue(dropped.unchecked.isEmpty)
        XCTAssertFalse(dropped.showsNothing(offered: []))
        XCTAssertEqual(dropped.summary(offered: []), "Off")
    }

    // MARK: Summary

    /// The summary says Any indicator when every indicator is checked, and how many are when some aren't.
    func testSummaryCountsWhatIsChecked() {
        XCTAssertEqual(IndicatorFilter().summary(offered: offered), "Off")
        let all = on()
        XCTAssertEqual(all.summary(offered: offered), "Any indicator")
        let some = checking([persistence], false, all)
        XCTAssertEqual(some.summary(offered: offered), "3 of 4")
        XCTAssertEqual(checking([execution, untagged], false, some).summary(offered: offered), "1 of 4")
        XCTAssertEqual(checking([persistence], true, some).summary(offered: offered), "Any indicator")
    }

    // MARK: Open and closed

    /// Every group is closed to start, and a click opens it and closes it.
    func testEveryGroupIsCollapsedByDefault() throws {
        let groups = on().checklist(offered: offered).groups
        var expansion = IndicatorChecklistExpansion()
        XCTAssertEqual(groups.map { expansion.isOpen($0, search: "") }, [false, false, false])
        expansion.toggle(groups[1], search: "")
        XCTAssertEqual(groups.map { expansion.isOpen($0, search: "") }, [false, true, false])
        expansion.toggle(groups[1], search: "")
        XCTAssertEqual(groups.map { expansion.isOpen($0, search: "") }, [false, false, false])
        expansion.toggle(groups[0], search: "")
        expansion = IndicatorChecklistExpansion()
        XCTAssertEqual(expansion, IndicatorChecklistExpansion())
        XCTAssertEqual(groups.map { expansion.isOpen($0, search: "  ") }, [false, false, false])
    }

    /// A search opens the groups that hold an indicator whose name or technique it matches, ignoring case.
    func testASearchOpensTheTacticThatHoldsAMatch() throws {
        let groups = on().checklist(offered: offered).groups
        let expansion = IndicatorChecklistExpansion()
        let open = { (search: String) in groups.map { expansion.isOpen($0, search: search) } }
        XCTAssertEqual(open("login item"), [false, true, false], "A name")
        XCTAssertEqual(open("T1059"), [true, false, false], "A technique")
        XCTAssertEqual(open("  t1543.001 "), [false, true, false], "Case and spaces")
        XCTAssertEqual(open("TEMPORARY"), [true, false, false])
        XCTAssertEqual(open("unlabeled"), [false, false, true], "An indicator with no tactic")
        XCTAssertEqual(open("t1"), [true, true, false])
        XCTAssertEqual(open("no such indicator"), [false, false, false])
        XCTAssertTrue(on().checklist(offered: offered).matches("T1547"))
        XCTAssertFalse(on().checklist(offered: offered).matches("persistence"), "A tactic's name isn't matched")
        XCTAssertFalse(on().checklist(offered: offered).matches(""))
    }

    /// A click reverses what the search did to a group until the search changes, and doesn't change the groups
    /// opened without one.
    func testAClickDuringASearchLastsUntilTheSearchChanges() throws {
        let groups = on().checklist(offered: offered).groups
        var expansion = IndicatorChecklistExpansion()
        expansion.toggle(groups[0], search: "")
        expansion.toggle(groups[1], search: "login")
        expansion.toggle(groups[2], search: "login")
        XCTAssertEqual(groups.map { expansion.isOpen($0, search: "login") }, [false, false, true])
        expansion.searchChanged()
        XCTAssertEqual(groups.map { expansion.isOpen($0, search: "login") }, [false, true, false])
        XCTAssertEqual(groups.map { expansion.isOpen($0, search: "") }, [true, false, false])
    }
}
