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
/// titled as Details is and drawn with the same facts: each rule that matched by XProtect's name beside its
/// identifier, as File type shows a Mach-O's type, Apple's report-only rules marked, an arrow that shows the rule in
/// Settings > XProtect Rules, and the XProtect version. A file that wasn't scanned says why.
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

    /// One rule that matched: XProtect's name for it, its identifier beside it when the two differ, a mark on a
    /// rule XProtect only reports, and an arrow that shows the rule in Settings.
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
                CalloutBadge.reportOnly
            }
            ShowRuleButton(identifier: identifier, name: name)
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


// MARK: - Show a rule
/// The arrow after a rule that matched: it asks Settings > XProtect Rules to show the rule
/// (``XProtectRuleReveal``), then opens the Settings window, or brings it to the front when it's open.
struct ShowRuleButton: View {
    /// The rule's identifier.
    let identifier: String
    /// XProtect's name for it.
    let name: String
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Button {
            XProtectRuleReveal.shared.identifier = identifier
            openWindow(id: ProjectSutroApp.settingsWindow)
        } label: {
            Image(systemName: "arrow.up.right.circle.fill")
                .imageScale(.large)
                .foregroundStyle(Color.accentColor)
                .contentShape(Circle())
        }
        .buttonStyle(.plain)
        .help("Show in Settings")
        .accessibilityLabel("Show \(name) in Settings")
    }
}
