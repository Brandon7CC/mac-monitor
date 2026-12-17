//
//  IndicatorCollectionDraftTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - A collection as its sheet edits it
/// Pins the collection sheet's draft and its check: entries keyed by id, which keep their values when a row above is
/// removed, the problem under each field and entry, the indicators that use the collection with the size each
/// expands to, why its name can't change and why it can't be deleted, and when Save is on.
final class IndicatorCollectionDraftTests: XCTestCase {
    /// The launch folders, which "Launch" uses, and the program names, which "Fetch" uses on a name.
    private func set() throws -> IndicatorSet {
        let indicators = [collectionUser("Launch"),
                          collectionUser("Fetch", comparing: "process.executable.name", in: "programs"),
                          ownIndicator("Plain", "process.pid == 1")]
        return IndicatorSet(indicators, collections: try IndicatorCollections([programNames(), launchFolders()]))
    }

    /// A new collection starts with one empty Is entry. While its name and value are empty no line shows, and Save
    /// waits for both.
    func testANewCollectionStartsEmpty() throws {
        var draft = IndicatorCollectionDraft(nil)
        XCTAssertTrue(draft.isNew)
        XCTAssertTrue(draft.hasChanges)
        XCTAssertEqual(draft.rows.map(\.entry), [.init(.literal, "")])
        let empty = IndicatorCollectionCheck(draft, in: try set())
        XCTAssertNil(empty.nameProblem)
        XCTAssertEqual(empty.entryProblems, [:])
        XCTAssertFalse(empty.canSave)
        XCTAssertFalse(empty.canDelete)
        XCTAssertTrue(empty.users.isEmpty)

        draft.name = "hosts"
        draft[entry: draft.rows[0].id].value = "example.com"
        XCTAssertTrue(IndicatorCollectionCheck(draft, in: try set()).canSave)
        XCTAssertEqual(draft.collection, IndicatorCollection(name: "hosts", entries: [.init(.literal, "example.com")]))
    }

    /// A saved collection opens as it is, so Save is off until something changes, a value's bytes included.
    func testSaveWaitsForAChange() throws {
        var draft = IndicatorCollectionDraft(programNames())
        XCTAssertFalse(draft.isNew)
        XCTAssertEqual(draft.collection, programNames())
        XCTAssertFalse(IndicatorCollectionCheck(draft, in: try set()).canSave)
        draft.description = "Programs that fetch files."
        let changed = IndicatorCollectionCheck(draft, in: try set())
        XCTAssertTrue(changed.canSave, "\(changed.users.compactMap(\.problem))")
        draft.description = ""
        XCTAssertFalse(draft.hasChanges)
        var composed = IndicatorCollectionDraft(programNames(["Caf\u{e9}"]))
        XCTAssertFalse(composed.hasChanges)
        composed[entry: composed.rows[0].id].value = "Cafe\u{301}"
        XCTAssertTrue(composed.hasChanges)
    }

    /// Rows go by id: removing one leaves the rows after it with their ids and values, and a new row is matched as
    /// the last one is. A collection has 1,000 entries at most.
    func testRowsKeepTheirIdsAndValues() throws {
        var draft = IndicatorCollectionDraft(launchFolders())
        let first = draft.rows[0].id
        let added = try XCTUnwrap(draft.addEntry())
        XCTAssertEqual(draft[entry: added], .init(.homeSubpath, ""))
        draft[entry: added].value = "Library/LaunchDaemons"
        draft.removeEntry(first)
        XCTAssertEqual(draft.rows.map(\.id).last, added)
        XCTAssertEqual(draft[entry: added].value, "Library/LaunchDaemons")
        XCTAssertEqual(draft.rows.count, 2)
        draft.removeEntry(first)
        XCTAssertEqual(draft.rows.count, 2)
        draft[entry: first].value = "gone"
        XCTAssertFalse(draft.collection.entries.map(\.value).contains("gone"))

        var full = IndicatorCollectionDraft(programNames((0..<1_000).map { "p\($0)" }))
        XCTAssertFalse(full.canAddEntry)
        XCTAssertNil(full.addEntry())
        XCTAssertEqual(full.rows.count, 1_000)
    }

    /// Each entry's line is its own: its value's problem, or, for an entry listed above already, that it's listed
    /// twice, under the second only. The count's and the name's lines are their own too.
    func testProblemsByEntryAndField() throws {
        var draft = IndicatorCollectionDraft(launchFolders())
        let (first, second) = (draft.rows[0].id, draft.rows[1].id)
        draft[entry: first].value = "/Library/LaunchAgents/"
        draft[entry: second] = .init(.subpath, "/Library/LaunchAgents/")
        let check = IndicatorCollectionCheck(draft, in: try set())
        let trailing = IndicatorCollection.Entry(.subpath, "/Library/LaunchAgents/").problem
        XCTAssertNotNil(trailing)
        XCTAssertEqual(check.entryProblems[first], trailing)
        XCTAssertEqual(check.entryProblems[second], check.entryProblems[first])
        XCTAssertFalse(check.canSave)

        draft[entry: first].value = "/Library/LaunchAgents"
        draft[entry: second].value = "/Library/LaunchAgents"
        let twice = IndicatorCollectionCheck(draft, in: try set())
        XCTAssertNil(twice.entryProblems[first])
        XCTAssertEqual(twice.entryProblems[second], #"It lists the subpath entry "/Library/LaunchAgents" twice."#)
        XCTAssertEqual(twice.entryProblems[second], draft.collection.problem)

        draft.removeEntry(first)
        draft.removeEntry(second)
        XCTAssertEqual(IndicatorCollectionCheck(draft, in: try set()).countProblem,
                       "A collection has 1 to 1,000 entries, not 0.")
        draft.name = "Launch"
        XCTAssertEqual(IndicatorCollectionCheck(draft, in: try set()).nameProblem, draft.collection.nameProblem)
        XCTAssertNotNil(draft.collection.nameProblem)
    }

    /// A new or renamed collection can't take a name another collection has, readable or not. Its own name is fine.
    func testANameAnotherCollectionHasIsRefused() throws {
        var draft = IndicatorCollectionDraft(nil)
        draft[entry: draft.rows[0].id].value = "a"
        draft.name = "programs"
        let taken = IndicatorCollectionCheck(draft, in: try set())
        XCTAssertEqual(taken.nameProblem, "This Mac already has a collection named $programs.")
        XCTAssertFalse(taken.canSave)
        draft.name = "newer"
        XCTAssertEqual(IndicatorCollectionCheck(draft, in: try set(), unreadable: ["newer"]).nameProblem,
                       "This Mac already has a collection named $newer.")

        var own = IndicatorCollectionDraft(programNames())
        own.description = "Changed"
        XCTAssertNil(IndicatorCollectionCheck(own, in: try set()).nameProblem)
        own.name = "launch_folders"
        XCTAssertNotNil(IndicatorCollectionCheck(own, in: try set()).nameProblem)
        let spare = IndicatorSet([], collections: try IndicatorCollections([launchFolders("spare")]))
        XCTAssertTrue(IndicatorCollectionCheck(IndicatorCollectionDraft(launchFolders("spare")), in: spare).canDelete)
    }

    /// The indicators that use a collection are listed, each with its expanded size, which follows the entries as
    /// they're edited. While any use it, its name can't change and it can't be deleted, and the lines say why.
    func testUsersLockTheNameAndRefuseDelete() throws {
        let set = try set()
        var draft = IndicatorCollectionDraft(launchFolders())
        let check = IndicatorCollectionCheck(draft, in: set)
        XCTAssertEqual(check.users.map(\.indicator.name), ["Launch"])
        let predicate = collectionUser("Launch").rule.predicates[0].predicate
        let expanded = try set.collections.expanded(predicate)
        XCTAssertEqual(check.users[0].length, expanded.count)
        XCTAssertEqual(check.users[0].size, "\(expanded.count) of 4,096 characters")
        XCTAssertNil(check.users[0].problem)
        XCTAssertTrue(check.isNameLocked)
        XCTAssertEqual(check.nameNote, "An indicator uses $launch_folders, so its name can't change.")
        XCTAssertFalse(check.canDelete)
        XCTAssertEqual(check.deleteNote, "“Launch” uses $launch_folders, so it can't be removed. Change it first.")

        draft.addEntry()
        draft[entry: draft.rows[2].id].value = "Library/LaunchDaemons"
        let longer = IndicatorCollectionCheck(draft, in: set)
        XCTAssertGreaterThan(try XCTUnwrap(longer.users[0].length), expanded.count)
        XCTAssertTrue(longer.canSave)

        let unused = IndicatorCollectionCheck(IndicatorCollectionDraft(launchFolders("spare")), in: set)
        XCTAssertTrue(unused.users.isEmpty)
        XCTAssertFalse(unused.isNameLocked)
        XCTAssertNil(unused.nameNote)
        XCTAssertNil(unused.deleteNote)
    }

    /// Two indicators that use a collection are both named, in Settings' order.
    func testSeveralUsersAreNamed() throws {
        let set = IndicatorSet([collectionUser("One"), collectionUser("Two")],
                               collections: try IndicatorCollections([launchFolders()]))
        let check = IndicatorCollectionCheck(IndicatorCollectionDraft(launchFolders()), in: set)
        XCTAssertEqual(check.nameNote, "2 indicators use $launch_folders, so its name can't change.")
        XCTAssertEqual(check.deleteNote,
                       "“One” and “Two” use $launch_folders, so it can't be removed. Change them first.")
    }

    /// A change that would stop an indicator that uses the collection from running is shown on that indicator, and
    /// Save stays off: an entry that matches paths on a field that isn't a path, or an expansion past 4,096
    /// characters. Neither has a size.
    func testAChangeThatStopsAUserCantBeSaved() throws {
        let set = try set()
        var draft = IndicatorCollectionDraft(programNames())
        draft.addEntry()
        draft[entry: draft.rows[2].id] = .init(.subpath, "/usr/bin")
        let paths = IndicatorCollectionCheck(draft, in: set)
        XCTAssertEqual(paths.users.map(\.indicator.name), ["Fetch"])
        XCTAssertNil(paths.users[0].length)
        XCTAssertNil(paths.users[0].size)
        XCTAssertEqual(paths.users[0].problem,
                       "$programs has subpath entries, which match paths, but process.executable.name isn't a path.")
        XCTAssertFalse(paths.canSave)

        let long = IndicatorCollectionDraft(programNames((0..<300).map { "program_number_\($0)" }))
        let tooLong = IndicatorCollectionCheck(long, in: set)
        XCTAssertNil(tooLong.users[0].length)
        XCTAssertEqual(tooLong.users[0].problem, "It expands to more than 4,096 characters.")
        XCTAssertFalse(tooLong.canSave)
    }

    /// The size is counted in UTF-16 units, as a predicate's parse counts it. An expansion within 4,096 characters but
    /// past 4,096 units, as decomposed accents make one, shows a size past the limit and says it's too long.
    func testTheSizeCountsUnits() throws {
        let docs = decomposedPaths(126)
        let set = IndicatorSet([collectionUser("Docs", in: "docs")], collections: try IndicatorCollections([docs]))
        let check = IndicatorCollectionCheck(IndicatorCollectionDraft(docs), in: set)
        let length = try XCTUnwrap(check.users.first?.length)
        XCTAssertGreaterThan(length, StreamFilter.Predicate.maxLength)
        XCTAssertEqual(check.users[0].size, "\(IndicatorCollection.grouped(length)) of 4,096 characters")
        XCTAssertEqual(check.users[0].problem, "It expands to more than 4,096 characters.")
    }

    /// The sheet edits the collection as it opened it. When the Mac's changed or was removed while the sheet was
    /// open, a line says so and Save stays off, so the other change isn't overwritten and a removed collection isn't
    /// added back. One removed can't be deleted. Once the Mac's is the collection being saved, nothing is said.
    func testAChangeMadeMeanwhileStopsSave() throws {
        var draft = IndicatorCollectionDraft(programNames())
        draft.description = "Programs that fetch files."
        let changed = IndicatorSet([], collections: try IndicatorCollections([programNames(["curl"])]))
        let check = IndicatorCollectionCheck(draft, in: changed)
        XCTAssertEqual(check.staleProblem,
                       "$programs changed since you opened it. Cancel and open it again to edit it as it is now.")
        XCTAssertFalse(check.canSave)
        XCTAssertTrue(check.canDelete)

        let removed = IndicatorCollectionCheck(draft, in: IndicatorSet([], collections: try IndicatorCollections([])))
        XCTAssertEqual(removed.staleProblem, "$programs was removed since you opened it.")
        XCTAssertFalse(removed.canSave)
        XCTAssertFalse(removed.canDelete)

        let saved = IndicatorSet([], collections: try IndicatorCollections([draft.collection]))
        XCTAssertNil(IndicatorCollectionCheck(draft, in: saved).staleProblem)
        XCTAssertNil(IndicatorCollectionCheck(draft, in: try set()).staleProblem)
        XCTAssertTrue(IndicatorCollectionCheck(draft, in: try set()).canSave)
        draft.name = "fetchers"
        let renamed = IndicatorSet([], collections: try IndicatorCollections([draft.collection]))
        XCTAssertNil(IndicatorCollectionCheck(draft, in: renamed).staleProblem)
        XCTAssertNil(IndicatorCollectionCheck(IndicatorCollectionDraft(nil), in: try set()).staleProblem)
    }

    /// A Mac with 256 collections takes no new one. An edit of one it has is fine.
    func testAFullMacTakesNoNewCollection() throws {
        let full = try IndicatorCollections((0..<IndicatorCollections.maxCount).map {
            programNames(["a"]).named("c\($0)")
        })
        let set = IndicatorSet([], collections: full)
        var draft = IndicatorCollectionDraft(nil)
        draft.name = "another"
        draft[entry: draft.rows[0].id].value = "a"
        let check = IndicatorCollectionCheck(draft, in: set)
        XCTAssertEqual(check.setProblem, "A Mac has 256 collections at most, not 257.")
        XCTAssertFalse(check.canSave)
        var edit = IndicatorCollectionDraft(full["c0"])
        edit.description = "Changed"
        XCTAssertNil(IndicatorCollectionCheck(edit, in: set).setProblem)
        XCTAssertTrue(IndicatorCollectionCheck(edit, in: set).canSave)
    }
}


private extension IndicatorCollection {
    /// - Parameter name: Another name.
    /// - Returns: It, under that name.
    func named(_ name: String) -> IndicatorCollection {
        var collection = self
        collection.name = name
        return collection
    }
}
