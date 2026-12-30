//
//  XProtectRulesSettingsView.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 11/26/26.
//

import SwiftUI
import SutroESFramework


// MARK: - Settings > XProtect Rules
/// Settings > XProtect Rules: the YARA rules Mac Monitor scans files and scripts with, from the XProtect bundle the
/// Security Extension scans with. A sortable table lists them, filtered by rule file or report-only and searched by
/// name, identifier or UUID. Selecting a rule shows it in the inspector beside the table, with its source. The
/// header says whether the Security Extension has the rules compiled and loaded, and a rule file that didn't load
/// says why under it. Event Facts' XProtect scan opens it at a rule that matched (``XProtectRuleReveal``).
struct XProtectRulesSettingsView: View {
    @EnvironmentObject var systemExtensionManager: EndpointSecurityManager
    /// This Mac's rules, once they're read.
    @State private var catalog: XProtectRuleCatalog?
    /// Whether the Security Extension has them loaded, or `nil` until it says, or when it can't.
    @State private var status: XProtectRuleStatus?
    @State private var isReading = true
    @State private var filter = Filter.all
    @State private var query = ""
    @State private var sortOrder = [KeyPathComparator(\XProtectRule.name)]
    @State private var selection: XProtectRule.ID?
    /// The rules the table shows. They're filtered and sorted again only when the filter, search or order changes.
    @State private var rows: [XProtectRule] = []
    /// The rule Event Facts asked to show.
    @ObservedObject private var reveal = XProtectRuleReveal.shared
    /// The inspector's width, which dragging the line beside it changes. It's kept between launches.
    @AppStorage("settingsXProtectRulesInspectorWidth") private var inspectorWidth = 320.0
    /// While the line is dragged, the inspector's width and the width the drag began at. The saved width takes it
    /// when the drag ends.
    @State private var drag: (width: Double, start: Double)?

    /// Which rules the table shows.
    enum Filter: String, CaseIterable, Identifiable {
        case all = "All", files = "Files", scripts = "Scripts", reportOnly = "Report-only"
        var id: String { rawValue }

        /// Does the filter keep a rule?
        ///
        /// - Parameter rule: The rule.
        /// - Returns: `true` when the table shows it.
        func keeps(_ rule: XProtectRule) -> Bool {
            switch self {
            case .all: true
            case .files: rule.file == .xprotect
            case .scripts: rule.file == .scripts
            case .reportOnly: rule.isReportOnly
            }
        }
    }

    var body: some View {
        // Read here, not in the geometry reader's closure, where macOS 13 misses the changes after the first.
        let inspector = drag?.width ?? inspectorWidth
        SettingsPage(pane: .xprotectRules, detail: detail) {
            ForEach(status?.problems ?? [], id: \.self) { problem in
                Label(problem, systemImage: "exclamationmark.triangle.fill").symbolRenderingMode(.multicolor)
            }
            HStack(spacing: 10) {
                Picker("Show", selection: $filter) {
                    ForEach(Filter.allCases) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented).labelsHidden().fixedSize()
                SettingsSearchField(text: $query, prompt: "Search rules")
            }
            GeometryReader { area in
                HStack(spacing: 0) {
                    table
                    divider(in: area.size.width)
                    XProtectRuleInspector(rule: catalog?.rules.first { $0.id == selection })
                        .frame(width: Self.inspectorWidth(inspector, in: area.size.width))
                        .background(Color(nsColor: .windowBackgroundColor))
                }
            }
            .background(Color(nsColor: .controlBackgroundColor))
            .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(.separator))
        }
        .task {
            catalog = await Task.detached(priority: .userInitiated) { XProtectRuleCatalog.read() }.value
            isReading = false
            rows = matches
            takeReveal()
        }
        .onChange(of: filter) { _ in rows = matches }
        .onChange(of: query) { _ in rows = matches }
        .onChange(of: sortOrder) { _ in rows = matches }
        .onChange(of: reveal.identifier) { _ in takeReveal() }
        .onAppear { systemExtensionManager.xprotectRuleStatus { status = $0 } }
    }

    /// Show the rule Event Facts asked for, once the rules are read: every rule file, searched for by the rule's
    /// identifier, and the rule selected so the inspector shows it. A rule this Mac's XProtect doesn't have leaves
    /// the search, which then says no rules match.
    private func takeReveal() {
        guard let identifier = reveal.identifier, !isReading else { return }
        reveal.identifier = nil
        filter = .all
        query = identifier
        rows = matches
        selection = catalog?.rules.first { $0.identifier == identifier }?.id
    }

    /// The line between the table and the inspector. Dragging it shares the width between them, to give a rule's
    /// source more room. It takes the pointer a few points to either side.
    ///
    /// - Parameter width: The width the table and the inspector share.
    /// - Returns: The line.
    private func divider(in width: Double) -> some View {
        Divider()
            .overlay {
                DividerHandle { distance in
                    guard let distance else {
                        inspectorWidth = drag?.width ?? inspectorWidth
                        return drag = nil
                    }
                    let start = drag?.start ?? Self.inspectorWidth(inspectorWidth, in: width)
                    drag = (Self.inspectorWidth(start - distance, in: width), start)
                }
                .frame(width: 9)
            }
            .zIndex(1)
    }

    /// - Parameters:
    ///   - wanted: The width asked for.
    ///   - total: The width the table and the inspector share.
    /// - Returns: The inspector's width: at least 240 points, and leaving the table 220 where there's room.
    private static func inspectorWidth(_ wanted: Double, in total: Double) -> Double {
        min(max(wanted, 240), max(240, total - 220))
    }

    /// The rules, sorted by the column picked, with each one's name, a mark on a report-only rule, its identifier
    /// and its rule file.
    private var table: some View {
        Table(rows, selection: $selection, sortOrder: $sortOrder) {
            TableColumn("Name", value: \.name) { rule in
                HStack(spacing: 5) {
                    Text(rule.name).lineLimit(1).help(rule.name)
                    if rule.isReportOnly {
                        /// A symbol rather than the inspector's badge, which left no room for the name.
                        Image(systemName: "binoculars.fill")
                            .imageScale(.small)
                            .foregroundStyle(CalloutBadge.reportOnly.color)
                            .help(CalloutBadge.reportOnly.help)
                            .accessibilityLabel(CalloutBadge.reportOnly.text)
                    }
                }
            }
            /// The name gets the larger share, so a report-only rule's name stays readable beside its mark. The
            /// identifier mostly repeats it, and the inspector shows it whole.
            .width(min: 80, ideal: 205)
            TableColumn("Identifier", value: \.identifier) { rule in
                Text(rule.identifier).font(.body.monospaced()).lineLimit(1).help(rule.identifier)
            }
            .width(min: 60, ideal: 65)
            TableColumn("File", value: \.file.title) { rule in
                Text(rule.file.title)
            }
            .width(min: 44, ideal: 56, max: 64)
        }
        .tableStyle(.inset(alternatesRowBackgrounds: true))
        .overlay {
            if isReading {
                ProgressView("Reading this Mac's XProtect rules")
            } else if catalog != nil, rows.isEmpty {
                Text("No rules match.").foregroundStyle(.secondary)
            }
        }
    }

    /// The rules the filter and the search keep, in the table's order.
    private var matches: [XProtectRule] {
        let query = query.trimmingCharacters(in: .whitespaces).lowercased()
        return (catalog?.rules ?? []).filter { rule in
            filter.keeps(rule) && (query.isEmpty || [rule.name, rule.identifier, rule.uuid ?? ""]
                .contains { $0.lowercased().contains(query) })
        }
        .sorted(using: sortOrder)
    }

    /// What the header says: the XProtect version, how many rules there are, and whether they're loaded when the
    /// Security Extension says, or that none could be read.
    private var detail: String? {
        guard !isReading else { return nil }
        guard let catalog else { return "This Mac's XProtect rules can't be read." }
        let loaded = status.map { " · " + $0.summary(listing: catalog.version) } ?? ""
        return "XProtect \(catalog.version) · \(catalog.rules.count) rules" + loaded
    }
}


// MARK: - Showing a rule
/// The rule Event Facts' XProtect scan asked Settings to show, until Settings > XProtect Rules shows it. A scan names
/// a rule by its identifier alone, not its rule file.
final class XProtectRuleReveal: ObservableObject {
    static let shared = XProtectRuleReveal()
    /// The rule's identifier, until the pane takes it.
    @Published var identifier: String?
}


// MARK: - Rule files
extension XProtectRuleFile {
    /// Its name in the table.
    var title: String { self == .xprotect ? "Files" : "Scripts" }
    /// What it scans, after its name in the inspector.
    var gloss: String { self == .xprotect ? "every file scanned" : "what osascript runs" }
}


// MARK: - Divider handle
/// The part of a vertical line that takes a drag, with the resize arrows for a pointer.
private struct DividerHandle: NSViewRepresentable {
    /// Called as the line is dragged, with how far the pointer is from where the drag began, in points, and with
    /// `nil` when the drag ends.
    let dragged: (Double?) -> Void

    func makeNSView(context: Context) -> Handle {
        Handle()
    }

    func updateNSView(_ view: Handle, context: Context) {
        view.dragged = dragged
    }

    /// The view under the pointer. A drag is followed from the window's own events until the button comes up, as a
    /// split view's divider is, so it carries on while the views beside the line are laid out again.
    final class Handle: NSView {
        var dragged: (Double?) -> Void = { _ in }

        override func resetCursorRects() {
            addCursorRect(bounds, cursor: .resizeLeftRight)
        }

        override func mouseDown(with event: NSEvent) {
            let start = event.locationInWindow.x
            window?.trackEvents(matching: [.leftMouseDragged, .leftMouseUp], timeout: NSEvent.foreverDuration,
                                mode: .eventTracking) { event, stop in
                let isDrag = event?.type == .leftMouseDragged
                self.dragged(isDrag ? event.map { $0.locationInWindow.x - start } : nil)
                stop.pointee = ObjCBool(!isDrag)
            }
        }
    }
}
