//
//  SettingsComponents.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 10/22/26.
//

import SwiftUI
import AppKit
import SutroESFramework


// MARK: - Panes
/// Settings' panes, as the sidebar lists them.
enum SettingsPane: String, CaseIterable, Identifiable {
    case securityExtension, subscriptions, pathMuting, indicators, xprotectRules, commandLine, telemetrySchema, general
    case eventTables, systemDetails

    /// The sidebar's groups under the Security Extension card, in order.
    static let groups: [[SettingsPane]] = [[.general], [.subscriptions, .pathMuting], [.indicators, .xprotectRules],
                                           [.commandLine, .telemetrySchema], [.eventTables, .systemDetails]]

    var id: String { rawValue }

    /// The pane's name.
    var title: String { facts.title }
    /// What the pane is for, in a sentence short enough to fit on its header's one line.
    var summary: String { facts.summary }
    /// The pane's SF Symbol.
    var symbol: String { facts.symbol }
    /// The pane's tile color.
    var tint: Color { facts.tint }
    /// Words the sidebar's search finds the pane by, beside its name.
    private var keywords: [String] { facts.keywords }

    /// What the sidebar and a pane's header show of a pane, kept together.
    private struct Facts {
        let title: String
        let summary: String
        let symbol: String
        let tint: Color
        let keywords: [String]
    }

    /// The pane's name, summary, symbol, tile color and search words.
    private var facts: Facts {
        switch self {
        case .securityExtension:
            return Facts(title: "Security Extension",
                         summary: "Runs as root, talks to Endpoint Security, and needs Full Disk Access.",
                         symbol: "checkmark.shield.fill", tint: Color(red: 0.2, green: 0.29, blue: 0.37),
                         keywords: ["full disk access", "fda", "install", "uninstall", "requirements"])
        case .subscriptions:
            return Facts(title: "Subscriptions", summary: "The Endpoint Security events Mac Monitor records.",
                         symbol: "bolt.fill", tint: .blue,
                         keywords: ["events", "exec", "fork", "subscribe", "close", "modified", "filter"])
        case .pathMuting:
            return Facts(title: "Path Muting",
                         summary: "Paths whose events are never captured, shared with macmonitor.",
                         symbol: "speaker.slash.fill", tint: .gray,
                         keywords: ["mute", "unmute", "path", "import", "export"])
        case .indicators:
            return Facts(title: "Indicators",
                         summary: "Predicates that mark events in the tables and in Event Facts.",
                         symbol: "sparkle.magnifyingglass", tint: .orange,
                         keywords: ["findings", "correlation", "groups", "predicate", "reflective",
                                    "applescript", "script", "marks"])
        case .xprotectRules:
            return Facts(title: "XProtect Rules",
                         summary: "The XProtect YARA rules Mac Monitor scans files and scripts with.",
                         symbol: "hand.raised.fill", tint: .indigo,
                         keywords: ["xprotect", "yara", "rules", "scan", "report only", "hunting"])
        case .commandLine:
            return Facts(title: "Command Line",
                         summary: "Stream events to a terminal or a pipe with sudo macmonitor.",
                         symbol: "terminal.fill", tint: Color(white: 0.22),
                         keywords: ["macmonitor", "terminal", "cli", "sudo"])
        case .telemetrySchema:
            return Facts(title: "Telemetry Schema",
                         summary: "eslogger's JSON plus enrichments, in every export and stream.",
                         symbol: "curlybraces", tint: .purple,
                         keywords: ["schema", "json", "validate", "trace", "export"])
        case .general:
            return Facts(title: "General",
                         summary: "Updates, warnings, enrichment, and how Event Facts draws the process tree.",
                         symbol: "gearshape.fill", tint: .gray,
                         keywords: ["update", "release notes", "version", "quit", "clear", "dark", "process tree",
                                    "enrichment", "xprotect", "yara", "scan", "network", "flows", "url"])
        case .eventTables:
            return Facts(title: "Context Menus",
                         summary: "What right-clicking an event offers: filter, mute or unsubscribe.",
                         symbol: "tablecells.fill", tint: .green,
                         keywords: ["event tables", "right click", "filter", "mute"])
        case .systemDetails:
            return Facts(title: "System Details",
                         summary: "This Mac, System Integrity Protection, and the Sensor ID.",
                         symbol: "cpu", tint: Color(white: 0.4),
                         keywords: ["sip", "csr", "macos", "sensor id", "processor", "memory"])
        }
    }

    /// The panes a release adds, by the version that added each. The sidebar marks them NEW in that release only.
    private static let added: [SettingsPane: String] = [.xprotectRules: "3.3."]

    /// Does the sidebar mark the pane NEW?
    ///
    /// - Parameters:
    ///   - version: Mac Monitor's version, such as 3.3.0.
    ///   - opened: The names of the panes opened before.
    /// - Returns: `true` for a pane this release added that hasn't been opened.
    func isNew(in version: String, opened: [String]) -> Bool {
        Self.added[self].map(version.hasPrefix) == true && !opened.contains(rawValue)
    }

    /// Does the sidebar's search find the pane?
    ///
    /// - Parameter query: What's typed.
    /// - Returns: `true` when nothing is typed, or the name or a keyword contains it.
    func matches(_ query: String) -> Bool {
        let query = query.trimmingCharacters(in: .whitespaces).lowercased()
        return query.isEmpty || ([title.lowercased()] + keywords).contains { $0.contains(query) }
    }
}


// MARK: - Pieces
/// A pane's colored tile with its white symbol, as System Settings draws them.
struct SettingsIconTile: View {
    let pane: SettingsPane
    var size: CGFloat = 22

    var body: some View {
        Image(systemName: pane.symbol)
            .font(.system(size: size * 0.52, weight: .semibold))
            .foregroundStyle(.white)
            .frame(width: size, height: size)
            .background(pane.tint.gradient, in: RoundedRectangle(cornerRadius: size * 0.26, style: .continuous))
            .accessibilityHidden(true)
    }
}


/// The top of every pane: a small tile, the pane's name, and what it's for on the same line, cut short where the
/// pane is narrow and whole when pointed at.
struct SettingsPaneHeader: View {
    let pane: SettingsPane
    /// What the line says in place of what the pane is for, or `nil`.
    var detail: String?

    var body: some View {
        HStack(spacing: 8) {
            SettingsIconTile(pane: pane)
            Text(pane.title).font(.headline).fixedSize()
            Text(detail ?? pane.summary)
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .truncationMode(.tail)
                .help(detail ?? pane.summary)
            Spacer(minLength: 0)
        }
    }
}


/// The sidebar's Security Extension card: its status under its name, as System Settings shows the Apple Account.
struct SettingsStatusCard: View {
    @EnvironmentObject var systemExtensionManager: EndpointSecurityManager

    var body: some View {
        let requirements = systemExtensionManager.requirements
        HStack(spacing: 10) {
            SettingsIconTile(pane: .securityExtension, size: 34)
            VStack(alignment: .leading, spacing: 1) {
                Text("Security Extension").fontWeight(.semibold)
                Text(requirements.isReady ? "Ready" : requirements.isSettled
                     ? requirements.nextStep?.title ?? "Ready" : "Checking…")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
        }
        .padding(.vertical, 4)
    }
}


/// A search field, as System Settings draws its own: AppKit's, so it takes each macOS's look, Escape and its cancel
/// button clear it, and VoiceOver reads it as a search field.
struct SettingsSearchField: NSViewRepresentable {
    @Binding var text: String
    /// The field's placeholder.
    var prompt = "Search"

    /// - Parameter context: The representable's context.
    /// - Returns: The search field, which says what's typed after each keystroke.
    func makeNSView(context: Context) -> NSSearchField {
        let field = NSSearchField()
        field.sendsSearchStringImmediately = true
        field.target = context.coordinator
        field.action = #selector(Coordinator.searched(_:))
        return field
    }

    /// Show the text and the placeholder as they are now.
    ///
    /// - Parameters:
    ///   - field: The search field.
    ///   - context: The representable's context.
    func updateNSView(_ field: NSSearchField, context: Context) {
        context.coordinator.text = $text
        if field.stringValue != text { field.stringValue = text }
        field.placeholderString = prompt
    }

    /// - Returns: What keeps the text in step with the field.
    func makeCoordinator() -> Coordinator {
        Coordinator(text: $text)
    }

    /// Keeps what the field sends: each keystroke, and nothing once Escape or its cancel button clears it.
    final class Coordinator: NSObject {
        var text: Binding<String>

        /// - Parameter text: The text the field edits.
        init(text: Binding<String>) {
            self.text = text
        }

        /// Keep what the field sends.
        ///
        /// - Parameter field: The search field.
        @objc func searched(_ field: NSSearchField) {
            if text.wrappedValue != field.stringValue { text.wrappedValue = field.stringValue }
        }
    }
}


/// A form row's small colored tile, as System Settings starts its rows: a white symbol on a color. A section's header
/// draws a larger one. A Mac without the symbol, such as an indicator's, draws its stand-in.
struct SettingsRowIcon: View {
    let symbol: String
    let tint: Color
    let size: CGFloat

    /// - Parameters:
    ///   - symbol: The SF Symbol.
    ///   - tint: The tile's color.
    ///   - size: The tile's width and height, 22 points for a row.
    init(_ symbol: String, _ tint: Color, size: CGFloat = 22) {
        self.symbol = symbol
        self.tint = tint
        self.size = size
    }

    var body: some View {
        Image(systemName: SymbolStandIn.drawn(for: symbol))
            .font(.system(size: size * 0.52, weight: .semibold))
            .foregroundStyle(.white)
            .frame(width: size, height: size)
            .background(tint.gradient, in: RoundedRectangle(cornerRadius: size / 4, style: .continuous))
            .accessibilityHidden(true)
    }
}


/// A form row's label with its tile: the name, and what it does underneath when there's more to say.
struct SettingsIconLabel: View {
    let title: String
    var detail: String?
    let icon: SettingsRowIcon

    /// - Parameters:
    ///   - title: The row's name.
    ///   - detail: What it does, if anything.
    ///   - symbol: The tile's SF Symbol.
    ///   - tint: The tile's color.
    init(_ title: String, detail: String? = nil, symbol: String, tint: Color) {
        self.title = title
        self.detail = detail
        self.icon = SettingsRowIcon(symbol, tint)
    }

    var body: some View {
        HStack(spacing: 10) {
            icon
            if let detail {
                SettingsLabel(title: title, detail: detail)
            } else {
                Text(title)
            }
        }
    }
}


/// Copies a string, then says so for a moment.
struct SettingsCopyButton: View {
    let text: String
    /// What's copied, for the button's help and VoiceOver, such as "the Sensor ID".
    let what: String
    /// A title beside the symbol, or the symbol alone.
    var title: String?
    @State private var copied = false

    var body: some View {
        Button {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(text, forType: .string)
            copied = true
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { copied = false }
        } label: {
            if let title {
                Label(copied ? "Copied" : title, systemImage: copied ? "checkmark" : "doc.on.doc")
            } else {
                Image(systemName: copied ? "checkmark" : "doc.on.doc")
            }
        }
        .buttonStyle(CopyButtonStyle(titled: title != nil))
        .help(copied ? "Copied" : "Copy \(what)")
        .accessibilityLabel("Copy \(what)")
    }
}


/// A titled copy button is a small bordered one, and a lone symbol is borderless, as System Settings draws them.
private struct CopyButtonStyle: PrimitiveButtonStyle {
    let titled: Bool

    func makeBody(configuration: Configuration) -> some View {
        if titled {
            Button(configuration).buttonStyle(.bordered).controlSize(.small)
        } else {
            Button(configuration).buttonStyle(.borderless)
        }
    }
}


// MARK: - Pane containers
/// A pane as a grouped form, as System Settings' panes are: the header, then the pane's sections.
struct SettingsForm<Content: View>: View {
    let pane: SettingsPane
    @ViewBuilder let content: Content

    var body: some View {
        Form {
            Section { SettingsPaneHeader(pane: pane) }
            content
        }
        .formStyle(.grouped)
    }
}


/// A pane whose view lays itself out (and scrolls), under the header.
struct SettingsPage<Content: View>: View {
    let pane: SettingsPane
    /// What the header says in place of what the pane is for, or `nil`.
    var detail: String?
    @ViewBuilder let content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            SettingsPaneHeader(pane: pane, detail: detail)
                .padding(12)
                .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 12))
                .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(.separator))
            content
        }
        .padding(20)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    }
}
