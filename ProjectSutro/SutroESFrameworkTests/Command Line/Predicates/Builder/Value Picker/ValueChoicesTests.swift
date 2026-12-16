//
//  ValueChoicesTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/15/26.
//

import XCTest
@testable import SutroESFramework


/// What the value picker offers for a key besides the trace's values: the schema's values, with descriptions, and
/// groups.
final class ValueChoicesTests: XCTestCase {
    /// A process's code signing type takes the schema's values, each described.
    func testCodeSigningTypesAreKnownAndDescribed() {
        let known = ValueChoices.known(for: "process.codesigning_type")
        XCTAssertEqual(known.map(\.value), ["PLATFORM", "DEVELOPER_ID", "APP_STORE", "ADHOC", "UNSIGNED", "UNKNOWN"])
        XCTAssertEqual(known.first { $0.value == "ADHOC" }?.description, "Signed without a certificate")
        XCTAssertTrue(known.allSatisfy { $0.description != nil })
    }

    /// A lineage key has no schema node, so its code signing types are a process's.
    func testALineageKeyTakesAProcesssCodeSigningTypes() {
        let process = ValueChoices.known(for: "process.codesigning_type").map(\.value)
        XCTAssertEqual(ValueChoices.known(for: "lineage.parent.codesigning_type").map(\.value), process)
        XCTAssertEqual(ValueChoices.known(for: "launched_by.codesigning_types").map(\.value), process)
    }

    /// An array of strings takes its items' values, as `mode_added` lists them.
    func testAnArrayTakesItsItemsValues() {
        XCTAssertEqual(ValueChoices.known(for: "event.setmode.mode_added").map(\.value),
                       ["executable", "setuid", "setgid", "world_writable"])
    }

    /// A Mach-O type takes every `MH_*` name, each described, and its programs and libraries are a group.
    func testMachOTypes() {
        let known = ValueChoices.known(for: "event.close.mach_o_type")
        XCTAssertTrue(known.map(\.value).contains("MH_KEXT_BUNDLE"))
        XCTAssertTrue(known.allSatisfy { $0.description != nil })
        XCTAssertEqual(ValueChoices.groups(for: "event.close.mach_o_type").first?.values,
                       ["MH_EXECUTE", "MH_DYLIB", "MH_BUNDLE"])
    }

    /// A key with no listed values, such as a path, has none and no groups.
    func testAPathHasNoChoices() {
        XCTAssertTrue(ValueChoices.known(for: "process.executable.path").isEmpty)
        XCTAssertTrue(ValueChoices.groups(for: "process.executable.path").isEmpty)
    }

    /// A file type identifier takes the families, and Gatekeeper's numeric file type doesn't.
    func testFileTypeGroups() {
        XCTAssertEqual(ValueChoices.groups(for: "event.close.file_type").map(\.name),
                       ["Archives", "Disk images", "Scripts", "Executables", "Property lists", "Documents", "Other"])
        XCTAssertFalse(ValueChoices.groups(for: "event.rename.file_type").isEmpty)
        XCTAssertTrue(ValueChoices.groups(for: "event.gatekeeper_user_override.file_type").isEmpty)
    }

    /// Every file type the classifier answers with is in exactly one family: its own, Mach-O's, scripts' and the
    /// special values.
    func testEveryFileTypeIsInOneFamily() {
        let grouped = ValueChoices.fileTypeGroups.flatMap(\.values)
        XCTAssertEqual(grouped.count, Set(grouped).count, "a file type is in two families")
        let answered = FileType.classified.map(\.identifier) + MachOHeader.identifiers.values
            + ShebangLine.identifiers.values + [FileType.empty, FileType.dyldSharedCache, FileType.replaced]
        XCTAssertEqual(Set(answered).subtracting(grouped), [])
    }

    /// The archives and disk images the shipped Archive written indicator compares with are the two families.
    func testArchivesAndDiskImagesAreTheShippedSet() {
        let groups = ValueChoices.fileTypeGroups
        let families = Set(groups.filter { ["Archives", "Disk images"].contains($0.name) }.flatMap(\.values))
        XCTAssertEqual(families.subtracting(["public.archive"]), [
            "public.zip-archive", "com.apple.xar-archive", "org.gnu.gnu-zip-archive", "public.bzip2-archive",
            "org.tukaani.xz-archive", "org.7-zip.7-zip-archive", "public.tar-archive", "com.apple.archive",
            "com.apple.disk-image-udif", "com.apple.disk-image-raw", "com.apple.disk-image-sparse",
            "com.apple.disk-image-sparse-bundle", "com.apple.disk-image",
        ])
    }
}
