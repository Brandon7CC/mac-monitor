//
//  ValuePickerModelTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/15/26.
//

import XCTest
@testable import SutroESFramework


/// What the value picker lists and how picking changes the set.
final class ValuePickerModelTests: XCTestCase {
    /// - Parameter model: A picker's model.
    /// - Returns: Its sections' titles, in order.
    private func sections(_ model: ValuePickerModel) -> [String] {
        model.lines.compactMap { if case .section(let title, _) = $0 { title } else { nil } }
    }

    /// - Parameters:
    ///   - section: A section's title.
    ///   - model: A picker's model.
    /// - Returns: The values listed under it.
    private func values(in section: String, _ model: ValuePickerModel) -> [String] {
        var inSection = false, values: [String] = []
        for line in model.lines {
            switch line {
            case .section(let title, _): inSection = title == section
            case .value(let value) where inSection: values.append(value)
            default: break
            }
        }
        return values
    }

    /// With no line to list, the picker says why: no suggestions, or nothing the search finds.
    func testTheEmptyNote() {
        var model = ValuePickerModel(keyPath: "process.executable.path", members: [])
        XCTAssertEqual(model.emptyNote, "No suggestions for this key. Type a value and press Return.")
        model.filter = "zz"
        XCTAssertEqual(model.emptyNote, "Nothing matches. Press Return to add it.")
        model.filter = ""
        model.seen = [SeenValues.Value("/bin/zsh", count: 3)]
        XCTAssertNil(model.emptyNote)
        XCTAssertEqual(ValuePickerModel(keyPath: "process.pid", members: [], takesNumbersOnly: true).emptyNote,
                       "No suggestions for this key. Type a number and press Return.")
    }

    /// The set first, then the schema's values it doesn't have, then the trace's values the others don't list.
    func testSectionsListEachValueOnce() {
        var model = ValuePickerModel(keyPath: "process.codesigning_type", members: ["ADHOC", "UNSIGNED"])
        model.seen = [SeenValues.Value("PLATFORM", count: 40), SeenValues.Value("", count: 2)]
        XCTAssertEqual(sections(model), ["In this set", "Known values", "Seen in this trace"])
        XCTAssertEqual(values(in: "In this set", model), ["ADHOC", "UNSIGNED"])
        XCTAssertEqual(values(in: "Known values", model), ["PLATFORM", "DEVELOPER_ID", "APP_STORE", "UNKNOWN"])
        XCTAssertEqual(values(in: "Seen in this trace", model), [""])
        XCTAssertEqual(model.count(of: "PLATFORM"), 40)
        XCTAssertEqual(model.mostSeen, 40)
    }

    /// With no trace, or none to offer, the trace's section isn't shown.
    func testNoTraceShowsNoTraceSection() {
        let model = ValuePickerModel(keyPath: "process.signing_id", members: ["com.apple.curl"])
        XCTAssertEqual(sections(model), ["In this set"])
    }

    /// A value picked goes at the end, and one put back leaves the rest in order and stays listed.
    func testPickingKeepsLinesInPlace() {
        var model = ValuePickerModel(keyPath: "process.codesigning_type", members: ["ADHOC", "UNSIGNED"])
        model.toggle("ADHOC")
        model.toggle("PLATFORM")
        XCTAssertEqual(model.members, ["UNSIGNED", "PLATFORM"])
        XCTAssertEqual(values(in: "In this set", model), ["ADHOC", "UNSIGNED"])
        XCTAssertTrue(values(in: "Known values", model).contains("PLATFORM"))
        model.toggle("ADHOC")
        XCTAssertEqual(model.members, ["UNSIGNED", "PLATFORM", "ADHOC"])
    }

    /// A group adds the values the set lacks, and takes them all out once it has them all.
    func testAGroupAddsOrRemovesItsValues() throws {
        var model = ValuePickerModel(keyPath: "event.close.file_type", members: ["public.zip-archive", "x"])
        let archives = try XCTUnwrap(model.groups.first { $0.name == "Archives" })
        XCTAssertEqual(model.state(of: archives), .some)
        model.toggle(archives)
        XCTAssertEqual(model.state(of: archives), .all)
        XCTAssertEqual(model.members.prefix(2), ["public.zip-archive", "x"])
        XCTAssertEqual(model.members.count, 1 + archives.values.count)
        model.toggle(archives)
        XCTAssertEqual(model.members, ["x"])
        XCTAssertEqual(model.state(of: archives), .none)
    }

    /// The search keeps values that contain it, ignoring case, and groups with any such value.
    func testSearchNarrowsValuesAndGroups() {
        var model = ValuePickerModel(keyPath: "event.close.file_type", members: ["public.ZIP-archive"])
        model.filter = "zip"
        XCTAssertEqual(values(in: "In this set", model), ["public.ZIP-archive"])
        let groups = model.lines.compactMap { if case .group(let group) = $0 { group } else { nil } }
        XCTAssertEqual(groups.map(\.name), ["Archives"])
        XCTAssertEqual(model.children(of: groups[0]), ["public.zip-archive", "org.gnu.gnu-zip-archive",
                                                       "public.bzip2-archive", "org.7-zip.7-zip-archive"])
    }

    /// Typed or pasted lines are added once each, and a key that holds numbers takes only numbers.
    func testAddingLines() {
        var model = ValuePickerModel(keyPath: "process.signing_id", members: ["a"])
        XCTAssertEqual(model.add("b\n\n a \nc\n").added, 2)
        XCTAssertEqual(model.members, ["a", "b", "c"])
        XCTAssertEqual(values(in: "In this set", model), ["a", "b", "c"])
        var numbers = ValuePickerModel(keyPath: "process.pid", members: [], takesNumbersOnly: true)
        let result = numbers.add("1\nlaunchd\n2")
        XCTAssertEqual(result.added, 2)
        XCTAssertEqual(result.refused, ["launchd"])
        XCTAssertEqual(numbers.members, ["1", "2"])
    }
}
