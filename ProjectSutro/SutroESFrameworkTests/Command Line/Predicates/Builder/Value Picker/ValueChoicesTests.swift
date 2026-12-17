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

    /// A process's code signing flags take every cs_blobs.h name, each with what it means.
    func testCodeSigningFlagNamesAreKnownAndDescribed() {
        let known = ValueChoices.known(for: "event.exec.target.codesigning_flag_names")
        XCTAssertEqual(known.map(\.value), ProcessHelpers.codeSigningFlagNames(Int64(UInt32.max)))
        XCTAssertEqual(known.count, 28)
        XCTAssertEqual(known.first { $0.value == "CS_RUNTIME" }?.description, "Hardened runtime")
        XCTAssertTrue(known.allSatisfy { $0.description != nil })
    }

    /// A name worked out from a number is from a table, which the schema lists, so the picker offers what the records
    /// hold: socket types, signals, mmap flags. A name with a number in it for a value the table lacks lists the
    /// table's.
    func testNamesFromTablesAreKnown() {
        let cases: [(String, [String])] = [
            ("event.uipc_connect.type_string", socketTypeNames.all),
            ("event.uipc_connect.domain_string", socketDomainNames.named),
            ("event.signal.signal_name", signalNames + ["UNKNOWN"]),
            ("event.mmap.flag_names", MemoryMappingNames.flags.all),
            ("event.tcc_modify.right_string", TCCModifyEvent.rightNames.all),
            ("action_type_string", ["ES_ACTION_TYPE_AUTH", "ES_ACTION_TYPE_NOTIFY", "UNKNOWN_ACTION"]),
        ]
        for (keyPath, values) in cases {
            XCTAssertEqual(ValueChoices.known(for: keyPath).map(\.value), values, keyPath)
        }
    }

    /// Every key the schema says is the name of a value, or the names of a number's flags, lists the values it takes,
    /// so a new one can't leave the picker empty. User and host names are any text.
    func testEveryNamedKeyListsItsValues() {
        let anyText: Set<String> = ["euid_human", "ruid_human", "uid_human", "remote_hostname"]
        let unlisted = RecordKeyPaths.shared.nodes.filter { keyPath, node in
            guard let summary = node.summary, summary.hasPrefix("The name of") || summary.hasPrefix("The names of"),
                  let key = keyPath.split(separator: ".").last, !anyText.contains(String(key)) else { return false }
            return node.values.isEmpty
        }
        XCTAssertEqual(unlisted.keys.sorted(), [])
    }

    /// Each value given a description is one the schema lists for a key of that name, so none goes stale.
    func testDescriptionsAreOfListedValues() {
        for keyPath in RecordKeyPaths.shared.nodes.keys {
            for known in ValueChoices.known(for: keyPath) where known.description != nil {
                XCTAssertTrue(RecordKeyPaths.shared.nodes[keyPath]?.values.contains(known.value) == true, keyPath)
            }
        }
        let described = Set(RecordKeyPaths.shared.nodes.keys.flatMap { ValueChoices.known(for: $0) }
            .filter { $0.description != nil }.map(\.value))
        XCTAssertTrue(described.isSuperset(of: ["ADHOC", "CS_ADHOC", "MH_DYLIB", "public", "inbound"]))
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
