//
//  AgentSettingsView.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 10/30/22.
//

import SwiftUI
import SutroESFramework
import Foundation


class UserPrefs: ObservableObject {
    // MARK: - Context menus
    // @note these are for non-process execution events
    @AppStorage("contextInitiatingEUIDFilter") var contextInitiatingEUIDFilter = true  // Enable filtering by `initiating_euid_human`
    @AppStorage("contextInitiatingPathFilter") var contextInitiatingPathFilter: Bool = true  // Enable filtering by `initiating_process_path`
    @AppStorage("contextTargetPathFilter") var contextTargetPathFilter: Bool = false  // Enable filtering by `target_path`
    @AppStorage("contextInitiatingPathMute") var contextInitiatingPathMute: Bool = true  // Enable muting by `initiating_process_path`
    @AppStorage("contextTargetPathMute") var contextTargetPathMute: Bool = false  // Enable muting by `target_path`
    @AppStorage("contextEventUnsubscribe") var contextEventUnsubscribe: Bool = true  // Enable event unsubscription by `es_event_type`
    
    // @note these are for the process execution events
    @AppStorage("contextExecInitiatingEUIDFilter") var contextExecInitiatingEUIDFilter = true  // EXEC: Enable filtering by `initiating_euid_human`
    @AppStorage("contextExecInitiatingPathFilter") var contextExecInitiatingPathFilter: Bool = false  // EXEC: Enable filtering by `initiating_process_path`
    @AppStorage("contextExecTargetPathFilter") var contextExecTargetPathFilter: Bool = true  // EXEC: Enable filtering by `target_path`
    @AppStorage("contextExecInitiatingPathMute") var contextExecInitiatingPathMute: Bool = false  // EXEC: Enable muting by `initiating_process_path`
    @AppStorage("contextExecTargetPathMute") var contextExecTargetPathMute: Bool = true  // EXEC: Enable muting by `target_path`
    @AppStorage("contextExecEventUnsubscribe") var contextExecEventUnsubscribe: Bool = true  // EXEC: Enable event unsubscription by `es_event_type`
    
    
    // MARK: - App lifecycle and state management
    @AppStorage("lifecycleAutoUpdate") var autoUpdates = true // When the app first launches it'll check for updates
    @AppStorage("lifecycleWarnBeforeQuit") var lifecycleWarnBeforeQuit = true  // Warn the user before quitting the app
    @AppStorage("lifecycleWarnBeforeClear") var lifecycleWarnBeforeClear = true  // Warn the user before clearing events
    
    // MARK: - Process tree
    // Which parents Event Facts' process tree follows is kept under ProcessLineageMode.storageKey: the View menu,
    // Settings and the tree each read it through their own @AppStorage, so each follows the others' changes.
    
    // MARK: - Dark mode
    @AppStorage("forcedDarkMode") var forcedDarkMode: Bool = false
    
    
    /// Put both event tables' context menus back as Mac Monitor ships them: Settings > Context Menus' Reset.
    public func resetContextPreferences() {
        contextInitiatingEUIDFilter = true
        contextInitiatingPathFilter = true
        contextTargetPathFilter = false
        contextInitiatingPathMute = true
        contextTargetPathMute = false
        contextEventUnsubscribe = true
        contextExecInitiatingEUIDFilter = true
        contextExecInitiatingPathFilter = false
        contextExecTargetPathFilter = true
        contextExecInitiatingPathMute = false
        contextExecTargetPathMute = true
        contextExecEventUnsubscribe = true
    }

    /// Reset the context menus, and warn again before quitting and clearing: Settings > General's Reset.
    public func resetAllPreferences() {
        resetContextPreferences()
        lifecycleWarnBeforeQuit = true
        lifecycleWarnBeforeClear = true
    }
}


// MARK: - Force dark mode
/// Force dark mode, for every window at once. A window's `preferredColorScheme` only takes when the window opens, so
/// switching it in Settings changed only windows opened afterwards. The app's appearance changes them all.
enum ForcedDarkMode {
    /// Where the preference is kept.
    static let key = "forcedDarkMode"
    /// Watches the preference, once it's being followed.
    private static var observer: NSObjectProtocol?

    /// Apply the preference now, and again whenever it changes, from Settings or the app menu.
    static func follow() {
        apply()
        guard observer == nil else { return }
        observer = NotificationCenter.default.addObserver(forName: UserDefaults.didChangeNotification, object: nil,
                                                          queue: .main) { _ in apply() }
    }

    /// Dark when the preference is on, and otherwise whatever the system is. A window opened later takes the app's
    /// appearance as it opens.
    private static func apply() {
        let name: NSAppearance.Name? = UserDefaults.standard.bool(forKey: key) ? .darkAqua : nil
        guard NSApp.appearance?.name != name else { return }
        NSApp.appearance = name.flatMap { NSAppearance(named: $0) }
        NSApp.windows.forEach(refreshTitleBar)
    }

    /// Have a window's title bar follow the window again. AppKit gives a title bar an appearance of its own, and on
    /// macOS 27.0 that one outlives a change of the app's appearance, so a window open already went dark under a
    /// title bar and toolbar that stayed light. With none of its own, the title bar takes the window's.
    ///
    /// - Parameter window: The window. One with no title bar, or whose title bar agrees with it, is left alone.
    private static func refreshTitleBar(of window: NSWindow) {
        guard let titleBar = window.standardWindowButton(.closeButton)?.superview, titleBar.appearance != nil,
              isDark(titleBar.effectiveAppearance) != isDark(window.effectiveAppearance) else { return }
        titleBar.appearance = nil
    }

    /// - Parameter appearance: An appearance, vibrant or not.
    /// - Returns: Is it a dark one?
    private static func isDark(_ appearance: NSAppearance) -> Bool {
        let dark: [NSAppearance.Name] = [.darkAqua, .vibrantDark]
        return appearance.bestMatch(from: dark + [.aqua, .vibrantLight]).map(dark.contains) ?? false
    }
}


// MARK: - Settings window
/// Mac Monitor's Settings, laid out as System Settings: a full-height sidebar with its search field and the Security
/// Extension's status card above the panes, and the pane's name in the toolbar beside Back and Forward.
struct AgentSettingsView: View {
    @Binding var allFilters: Filters
    @Binding var eventMaskEnabled: Bool

    /// The pane showing: General whenever Settings opens, or the pane Event Facts asked for.
    @State private var selection: SettingsPane = .general
    /// Is the window opening? On macOS 13 the sidebar's list then sends back the pane it showed before `onAppear`
    /// chose one, which would undo the pane Event Facts asked for, so the list's choice waits until it's open.
    @State private var isOpening = false
    /// What's typed in the sidebar's search field.
    @State private var query = ""
    /// The panes Back and Forward return to, most recent last.
    @State private var history = (back: [SettingsPane](), forward: [SettingsPane]())
    /// The new panes opened, by name and separated by commas, so the sidebar stops marking them NEW.
    @AppStorage("settingsOpenedNewPanes") private var opened = ""

    var body: some View {
        NavigationSplitView {
            List(selection: Binding(get: { selection }, set: { pane in if !isOpening { pane.map(show) } })) {
                if SettingsPane.securityExtension.matches(query) {
                    SettingsStatusCard().tag(SettingsPane.securityExtension)
                }
                ForEach(SettingsPane.groups.indices, id: \.self) { index in
                    let panes = SettingsPane.groups[index].filter { $0.matches(query) }
                    if !panes.isEmpty {
                        Section {
                            ForEach(panes) { pane in
                                Label {
                                    HStack {
                                        Text(pane.title)
                                        Spacer(minLength: 4)
                                        if pane.isNew(in: ReleaseNotes.version, opened: openedPanes) {
                                            CalloutBadge.new
                                        }
                                    }
                                } icon: {
                                    SettingsIconTile(pane: pane)
                                }
                                .tag(pane)
                            }
                        }
                    }
                }
            }
            .listStyle(.sidebar)
            /// The minimum as well: with the sidebar button removed, SwiftUI otherwise opens the sidebar at 144 points
            /// on first launch and saves that width.
            .frame(minWidth: 240)
            .navigationSplitViewColumnWidth(240)
            .modifier(NoSidebarToggle())
        } detail: {
            pane(selection)
                /// A minimum height of none, so the column's is the window's and never the pane's. SwiftUI asks a
                /// column for its smallest size at no width, where text that wraps and keeps its height
                /// (`fixedSize(horizontal: false, vertical: true)`) is a character wide and thousands of points
                /// tall. Outside a scroll view that became the pane's minimum height, and the split view was laid
                /// out that tall inside the window, its sidebar and the pane's top out of sight above it.
                .frame(maxWidth: .infinity, minHeight: 0, maxHeight: .infinity, alignment: .top)
                .navigationTitle(selection.title)
                .toolbar {
                    ToolbarItem(placement: .navigation) {
                        ControlGroup {
                            Button(action: goBack) { Label("Back", systemImage: "chevron.left") }
                                .disabled(history.back.isEmpty)
                                .keyboardShortcut("[", modifiers: .command)
                                .help("Back")
                            Button(action: goForward) { Label("Forward", systemImage: "chevron.right") }
                                .disabled(history.forward.isEmpty)
                                .keyboardShortcut("]", modifiers: .command)
                                .help("Forward")
                        }
                        .controlGroupStyle(.navigation)
                    }
                }
        }
        .searchable(text: $query, placement: .sidebar, prompt: "Search")
        /// The window can keep its view when it closes, so start over at General each time it opens. Event Facts'
        /// Show in Settings opens Indicators instead, and its XProtect scan's arrow opens XProtect Rules.
        .onAppear {
            isOpening = true
            selection = Self.requestedPane ?? .general
            history = ([], [])
            markOpened(selection)
            DispatchQueue.main.async { isOpening = false }
        }
        .onReceive(IndicatorStore.shared.$revealRequest) { request in
            if request != nil { show(.indicators) }
        }
        .onReceive(IndicatorStore.shared.$chooserRequest) { request in
            if request != nil { show(.indicators) }
        }
        .onReceive(XProtectRuleReveal.shared.$identifier) { identifier in
            if identifier != nil { show(.xprotectRules) }
        }
        .frame(minWidth: 820, idealWidth: 1000, maxWidth: .infinity, minHeight: 560, idealHeight: 720,
               maxHeight: .infinity)
    }

    /// Show a pane, remembering the one it replaces for Back.
    ///
    /// - Parameter pane: The pane.
    private func show(_ pane: SettingsPane) {
        markOpened(pane)
        guard pane != selection else { return }
        history.back.append(selection)
        history.forward.removeAll()
        selection = pane
    }

    /// Stop marking a new pane NEW, once it's opened.
    ///
    /// - Parameter pane: The pane.
    private func markOpened(_ pane: SettingsPane) {
        if pane.isNew(in: ReleaseNotes.version, opened: openedPanes) {
            opened = (openedPanes + [pane.rawValue]).joined(separator: ",")
        }
    }

    /// The names of the new panes opened before.
    private var openedPanes: [String] { opened.split(separator: ",").map(String.init) }

    /// The pane Settings was asked to open at, if it was: Indicators to show an indicator or the New Indicator sheet,
    /// or XProtect Rules to show a rule.
    private static var requestedPane: SettingsPane? {
        let store = IndicatorStore.shared
        if store.revealRequest != nil || store.chooserRequest != nil { return .indicators }
        return XProtectRuleReveal.shared.identifier == nil ? nil : .xprotectRules
    }

    /// Return to the pane shown before this one.
    private func goBack() {
        guard let pane = history.back.popLast() else { return }
        history.forward.append(selection)
        selection = pane
    }

    /// Return to the pane Back left.
    private func goForward() {
        guard let pane = history.forward.popLast() else { return }
        history.back.append(selection)
        selection = pane
    }

    /// A pane's view.
    ///
    /// - Parameter pane: The pane.
    /// - Returns: Its view.
    @ViewBuilder
    private func pane(_ pane: SettingsPane) -> some View {
        switch pane {
        case .securityExtension: SecurityExtensionSettingsView()
        case .general: GeneralSettingsView()
        case .systemDetails: SystemDetailsSettingsView()
        case .subscriptions: SubscriptionsSettingsView(allFilters: $allFilters, eventMaskEnabled: $eventMaskEnabled)
        case .pathMuting: PathMutingSettingsView()
        case .indicators: IndicatorsSettingsView()
        case .xprotectRules: XProtectRulesSettingsView()
        case .commandLine: SettingsPage(pane: pane) { CommandLineToolSettingsView() }
        case .telemetrySchema: TelemetrySchemaSettingsView()
        case .eventTables: ContextMenuSettingsView()
        }
    }
}


/// System Settings' sidebar can't be hidden, so neither can this one: no sidebar button in the toolbar (macOS 14+).
private struct NoSidebarToggle: ViewModifier {
    func body(content: Content) -> some View {
        if #available(macOS 14, *) {
            content.toolbar(removing: .sidebarToggle)
        } else {
            content
        }
    }
}
