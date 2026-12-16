//
//  ValueChoices.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/15/26.
//

import Foundation


// MARK: - Values a key takes
/// What a builder row's value picker offers for a key path besides the trace's values: the values the telemetry schema
/// lists for it, each with a short description where one helps, and groups of values that go together, such as the
/// file types of archives. The schema lists the values of each key named from a table, from that same table, so the
/// picker offers what the records hold.
enum ValueChoices {
    /// A value the schema lists for a key.
    struct Known: Hashable {
        let value: String
        /// What it means, or `nil` when the value says it.
        let description: String?
    }

    /// Values that go together, which the picker adds or removes as one.
    struct Group: Hashable {
        let name: String
        let values: [String]
    }

    /// - Parameter keyPath: A row's key path.
    /// - Returns: The values the schema lists for it, or for a lineage key the process's key it reads, in the
    ///   schema's order. None when it lists none.
    static func known(for keyPath: String) -> [Known] {
        let schemaKeyPath = LineageField.processKeyPath(of: keyPath) ?? keyPath
        let described = descriptions[lastKey(of: schemaKeyPath)] ?? [:]
        return (RecordKeyPaths.shared.nodes[schemaKeyPath]?.values ?? [])
            .map { Known(value: $0, description: described[$0]) }
    }

    /// - Parameter keyPath: A row's key path.
    /// - Returns: The groups of values it takes: file type families for a `file_type` that holds type identifiers, and
    ///   the Mach-O types that run as code for a `mach_o_type`. None for any other key.
    static func groups(for keyPath: String) -> [Group] {
        switch lastKey(of: keyPath) {
        case "file_type" where RecordKeyPaths.shared.nodes[keyPath]?.type == "string": fileTypeGroups
        case "mach_o_type": [Group(name: "Programs and libraries", values: ["MH_EXECUTE", "MH_DYLIB", "MH_BUNDLE"])]
        default: []
        }
    }

    /// - Parameter keyPath: A key path.
    /// - Returns: Its last key, such as `file_type`.
    private static func lastKey(of keyPath: String) -> String {
        keyPath.split(separator: ".").last.map(String.init) ?? ""
    }

    /// The file types a `file_type` holds, in families. Every type identifier the classifier answers with is in one,
    /// and so are the special values (`ValueChoicesTests` checks it).
    static let fileTypeGroups: [Group] = {
        let id: (FileType) -> String = { $0.identifier }
        let archives: [FileType] = [.zip, .gzip, .bzip2, .xz, .sevenZip, .tar, .appleArchive, .xar, .archive]
        let images: [FileType] = [.diskImage, .rawDiskImage, .sparseDiskImage, .sparseBundle, .encryptedDiskImage]
        let scripts = [FileType.script.identifier] + Set(ShebangLine.identifiers.values).sorted()
            + [FileType.compiledAppleScript.identifier]
        let executables = [FileType.machOBinary.identifier] + Set(MachOHeader.identifiers.values).sorted()
            + [FileType.elf, .windowsExecutable, .javaClass].map(id)
        return [
            Group(name: "Archives", values: archives.map(id)),
            Group(name: "Disk images", values: images.map(id)),
            Group(name: "Scripts", values: scripts),
            Group(name: "Executables", values: executables),
            Group(name: "Property lists", values: [FileType.binaryPropertyList, .xmlPropertyList].map(id)),
            Group(name: "Documents", values: [FileType.pdf, .officeOpenXML, .openDocument, .epub].map(id)),
            Group(name: "Other", values: [FileType.data, .plainText].map(id)
                  + [FileType.empty, FileType.dyldSharedCache, FileType.replaced]),
        ]
    }()

    /// Short descriptions of the values whose names don't say enough, by the key's last key, then by value.
    private static let descriptions: [String: [String: String]] = [
        "codesigning_type": [
            "PLATFORM": "Part of macOS", "DEVELOPER_ID": "Developer ID", "APP_STORE": "From the Mac App Store",
            "ADHOC": "Signed without a certificate", "UNSIGNED": "Not signed",
            "UNKNOWN": "Signed, its certificate not told",
        ],
        "file_quarantine_type": [
            "OPT_IN": "Opted in", "FORCED": "Forced by Apple", "DISABLED": "Doesn't apply",
        ],
        "remote_address_scope": [
            "public": "On the internet", "private": "RFC 1918 or unique local", "shared": "Carrier grade NAT",
            "link_local": "This link only", "loopback": "This Mac", "reserved": "Never routed",
        ],
        "direction": ["inbound": "Opened by the remote side", "outbound": "Opened by this Mac"],
        "sip_status": ["custom": "Some protections off"],
        "mode_added": ["executable": "An execute bit", "world_writable": "Writable by anyone"],
        "status": [
            "too_large": "Over 32 MB", "over_budget": "The scanner's CPU share was spent",
            "busy": "Couldn't finish in time", "unreadable": "Couldn't be read",
            "changed": "Its size changed first", "unavailable": "XProtect's rules weren't loaded",
            "timed_out": "libyara timed out", "too_many_matches": "libyara stopped at too many matches",
        ],
        "codesigning_flag_names": Dictionary(uniqueKeysWithValues: ProcessHelpers.codeSigningFlags(Int64(UInt32.max))
            .map { ($0.name, $0.summary) }),
        "mach_o_type": [
            "MH_EXECUTE": "Executable", "MH_DYLIB": "Dynamic library", "MH_BUNDLE": "Bundle, loaded as it runs",
            "MH_OBJECT": "Object file", "MH_CORE": "Core file", "MH_DYLINKER": "The dynamic linker",
            "MH_KEXT_BUNDLE": "Kernel extension", "MH_FILESET": "File set", "MH_DSYM": "Debug symbols",
            "MH_PRELOAD": "Preloaded executable", "MH_FVMLIB": "Fixed VM library", "MH_DYLIB_STUB": "Library stub",
            "MH_GPU_EXECUTE": "GPU executable", "MH_GPU_DYLIB": "GPU library",
        ],
    ]
}
