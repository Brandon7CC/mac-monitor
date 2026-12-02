//
//  XProtectScanBox.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 11/25/26.
//

import SwiftUI
import SutroESFramework


// MARK: - XProtect scan
/// What scanning a written file with Apple's XProtect rules found, as a section of its own below the file's facts,
/// titled as Context items is and drawn with the same facts: each rule that matched by XProtect's name beside its
/// identifier, as File type shows a Mach-O's type, Apple's report-only rules marked, and the XProtect version. A file
/// that wasn't scanned says why.
struct XProtectScanBox: View {
    /// The scan.
    let scan: YaraScan

    var body: some View {
        Divider()
        Label("**XProtect scan**", systemImage: "xmark.shield").font(.title2).padding([.leading], 5.0)
        FactsBox {
            if scan.status != YaraScan.scanned {
                FactRow {
                    Fact("Not scanned", scan.status)
                    InfoTip(text: Self.reason(scan.status))
                }
            } else if scan.rules.isEmpty {
                FactRow(name: "Rules matched", value: "None")
            } else {
                ForEach(Array(zip(scan.rules, scan.names).enumerated()), id: \.offset) { _, rule in
                    ruleRow(identifier: rule.0, name: rule.1)
                }
            }
            if let version = scan.xprotect_version {
                FactRow(name: "XProtect version", value: version)
            }
        }
    }

    /// One rule that matched: XProtect's name for it, its identifier beside it when the two differ, and a mark on a
    /// rule XProtect only reports.
    ///
    /// - Parameters:
    ///   - identifier: The rule's identifier.
    ///   - name: XProtect's name for it.
    /// - Returns: The row.
    private func ruleRow(identifier: String, name: String) -> some View {
        FactRow {
            Fact("XProtect rule", name)
            if name != identifier {
                FactValue(identifier)
            }
            if scan.report_only.contains(identifier) {
                CalloutBadge(text: "Report only", color: .purple,
                             help: "XProtect only reports this rule and never acts on it (match_type = 4), as for "
                                + "Apple's hunting rules.")
            }
        }
    }

    /// Why a file wasn't scanned, in words.
    ///
    /// - Parameter status: The scan's status.
    /// - Returns: The reason.
    static func reason(_ status: String) -> String {
        switch status {
        case YaraScan.tooLarge: return "The file is larger than the 32 MB the scanner reads."
        case YaraScan.overBudget: return "The scanner had spent its share of the CPU."
        case YaraScan.busy: return "The scan couldn't finish within half a second, behind the files before it."
        case YaraScan.unreadable: return "The file was gone, not downloaded, or one its writer couldn't read."
        case YaraScan.changed: return "The file was written again before it was read. The close of that write is "
            + "scanned."
        case YaraScan.unavailable: return "Apple's XProtect rules couldn't be loaded on this Mac."
        case YaraScan.timedOut: return "The scan ran past its time."
        case YaraScan.tooManyMatches: return "So many strings matched that the scan stopped."
        default: return "The scan says \(status)."
        }
    }
}
