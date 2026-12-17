//
//  ProjectSutroApp.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 7/5/22.
//

import SwiftUI
import SutroESFramework
import OSLog

/// Mac Monitor: *Project Sutro*
///
///
/// Author: Brandon Dalton
///
@main
struct ProjectSutroApp: App {
    /// ``AppDelegate`` handles responding to ``AppDelegate/applicationShouldTerminate(_:)``.
    ///
    /// This way we can give users the option to confirm before quitting
    @NSApplicationDelegateAdaptor(AppDelegate.self) var appDelegate
    
    /// Opens any of the app's windows, by its identifier or the value it shows: a main window, Settings, the
    /// Telemetry Schema window, the predicate editor, an event's Event Facts, or an indicator's editor.
    @Environment(\.openWindow) private var openWindow
    
    /// The main window's identifier, to open one for a trace when none is open.
    static let mainWindow = "main"
    /// The Telemetry Schema window's identifier: Help > Telemetry Schema...
    static let schemaWindow = "telemetry-schema"
    /// The Settings window's identifier: Mac Monitor > Settings... (⌘,).
    static let settingsWindow = "settings"
    /// The predicate editor's own window, when it's popped out of the main window.
    static let predicateEditorWindow = "predicate-editor"
    
    /// Track everything going on with System Events and the Security Extension
    @StateObject var systemExtensionManager: EndpointSecurityManager = EndpointSecurityManager()
    /// What the windows show: a live recording, or a trace opened with File > Open Trace... (#38).
    @StateObject private var traceSession = TraceSession()
    /// The main window's predicate search, shared with the predicate editor's own window.
    @StateObject private var predicateSearch = EventSearchController()
    /// Track all filters offered by Mac Monitor
    @State private var allFilters: Filters = Filters()
    /// Load user preferences from ``UserDefaults``
    @State var userPrefs: UserPrefs = UserPrefs()
    
    /// Is a system trace occuring? Not at launch. Shared by every main window, so a new window doesn't reset it.
    @State private var recordingEvents: Bool = false
    /// Should the "System Security Unified" table be shown?
    @State var unifiedViewSelected: Bool = true
    /// Should the "Process Execution" table be shown?
    @State var processExecSelected: Bool = true
    /// Should the SwiftUI mini-chart be shown
    @State var viewMiniChart: Bool = true
    
    /// The currently selected System Event (i.e. table row)
    @State private var eventSelection = Set<ESMessage.ID>()
    /// The text to filter by in the context search field
    @State private var filterText: String = ""
    /// Is the event mask enabled?
    @State private var eventMaskEnabled: Bool = false
    
    @AppStorage("forcedDarkMode") private var forcedDarkMode = false
    /// Which parents Event Facts' process tree follows: View > Process tree, and Settings > General.
    @AppStorage(ProcessLineageMode.storageKey) private var processLineageMode = ProcessLineageMode.defaultMode
    
    // MARK: - Update Check State
    /// The check to show (``SwiftUI/View/updateCheckResult(_:)``): the update sheet, or the alert that says there's none.
    @State private var updateCheck: UpdateCheck?
    /// Used to disable the update button while a check is in progress.
    @State private var isCheckingForUpdate: Bool = false
    /// The newer indicator pack to offer (``SwiftUI/View/indicatorPackOffer(_:)``), in the first main window.
    @State private var packOffer: IndicatorPackOffer?
    
    @AppStorage("lifecycleWarnBeforeQuit") var shouldWarnBeforeAppQuit: Bool = false
    
    /// Was Mac Monitor launched only to deactivate the Security Extension? Then it never checks or activates it.
    static let deactivating = CommandLine.arguments.contains("--deactivate-security-extension")
    /// Has the launch update check run? Once per process: every main window appears, a new one or a trace's too.
    private static var checkedForUpdatesAtLaunch = false
    /// Was a newer indicator pack offered since Mac Monitor opened? Then it isn't offered again until it opens again.
    private static var offeredPackAtLaunch = false
    
    private static let logger = Logger(subsystem: "com.swiftlydetecting.agent", category: "ProjectSutroApp")
    
    init() {
        /// Secondary entry-point for handling Security Extension deactivation ``--deactivate-security-extension``
        if Self.deactivating {
            Self.logger.notice("Submitting deactivation request to the system. User interaction is required.")
            systemExtensionManager.uninstallSystemExtension()
        }
    }
    
    var body: some Scene {
        WindowGroup(id: Self.mainWindow) {
            VStack(alignment: .leading) {
                EventView(
                    recordingEvents: $recordingEvents,
                    unifiedViewSelected: $unifiedViewSelected,
                    processExecSelected: $processExecSelected,
                    viewMiniChart: $viewMiniChart,
                    eventSelection: $eventSelection,
                    filterText: $filterText,
                    search: predicateSearch,
                    allFilters: $allFilters,
                    eventMaskEnabled: $eventMaskEnabled
                )
                .padding(.bottom)
                .frame(minWidth: 1200, minHeight: 750)
            }
            .onAppear {
                ForcedDarkMode.follow()
                /// The Mac's indicators, over Mac Monitor's own connection to the Security Extension.
                IndicatorStore.shared.connect(systemExtensionManager)
                UserDefaults.standard.set(false, forKey: "lifecycleQuitInternal")
                /// If auto-updates are enabled then check at app launch, in the first main window only.
                if userPrefs.autoUpdates && EndpointSecurityManager.supportsUpdates && !Self.checkedForUpdatesAtLaunch {
                    Self.checkedForUpdatesAtLaunch = true
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) {
                        /// Quiet unless there's an update that wasn't skipped. A failed check says nothing.
                        let skipped = UserDefaults.standard.string(forKey: UpdateAvailableSheet.skippedVersionKey)
                        systemExtensionManager.checkForUpdates { check in
                            if case .newer(let details) = check, details.version != skipped { updateCheck = check }
                        }
                    }
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            .padding()
            /// A trace opened from Finder's Open With or `open -a` goes to a window that's already open (see
            /// `EventView`'s `onOpenURL`) rather than a new one. With no window open, SwiftUI opens one for it.
            .handlesExternalEvents(preferring: ["*"], allowing: ["*"])
            .updateCheckResult($updateCheck)
            /// Indicator pack updates are held back for a later release (`SavedIndicatorSet+Updates.swift`), so this
            /// finished offer is off.
            ///
            /// In the notify mode, a newer indicator pack the Security Extension found is offered once each time Mac
            /// Monitor opens, unless it was skipped.
            // .onReceive(IndicatorStore.shared.engine.$pack) { pack in
            //     guard !Self.offeredPackAtLaunch, pack?.mode == .notify, let available = pack?.available,
            //           available != UserDefaults.standard.integer(forKey: IndicatorPackSheet.skippedPackKey) else {
            //         return
            //     }
            //     Self.offeredPackAtLaunch = true
            //     IndicatorStore.shared.engine.lookForPack { look in
            //         if case .newer(let offer) = look, offer.sequence == available { packOffer = offer }
            //     }
            // }
            .indicatorPackOffer($packOffer)
            /// Last, so the window's content and its update sheet both have them.
            .environmentObject(systemExtensionManager)
            .environmentObject(userPrefs)
            .environmentObject(traceSession)
        }
        .commands {
            CommandGroup(after: .newItem) {
                Button("Open Trace…") {
                    traceSession.chooseTrace(recording: $recordingEvents, esm: systemExtensionManager,
                                             showWindow: showMainWindow)
                }
                .keyboardShortcut("o")
                
                Menu("Open Recent") {
                    ForEach(traceSession.recents, id: \.self) { url in
                        Button(url.lastPathComponent) {
                            traceSession.open(url, recording: $recordingEvents, esm: systemExtensionManager,
                                              showWindow: showMainWindow)
                        }
                    }
                    Divider()
                    Button("Clear Menu") { traceSession.clearRecents() }
                }
                .disabled(traceSession.recents.isEmpty)
            }
            
            CommandGroup(replacing: .appSettings) {
                Button("Settings…") { openWindow(id: Self.settingsWindow) }
                    .keyboardShortcut(",", modifiers: .command)
            }

            CommandGroup(replacing: .appInfo) {
                Button("About Mac Monitor") {
                    NSApplication.shared.orderFrontStandardAboutPanel(
                        options: [
                            .credits: NSAttributedString(
                                string: "Build name: \(Bundle.main.infoDictionary?["ProjectSutroBuildName"] as? String ?? "Unknown")",
                                attributes: [.font: NSFont.boldSystemFont(ofSize: NSFont.smallSystemFontSize)]
                            ),
                            .init(rawValue: "Copyright"): "2025 Brandon Dalton"
                        ]
                    )
                }
                
                Toggle("Warn before quitting?", isOn: $shouldWarnBeforeAppQuit)
                
                Toggle("Force dark mode", isOn: $forcedDarkMode)
                
                Divider()
                
                Button("Check for Updates") {
                    isCheckingForUpdate = true
                    systemExtensionManager.checkForUpdates { check in
                        (isCheckingForUpdate, updateCheck) = (false, check)
                    }
                }
                .disabled(isCheckingForUpdate || !EndpointSecurityManager.supportsUpdates)
                .help(EndpointSecurityManager.supportsUpdates ? "" : "Community builds don't update themselves.")
            }
            
            CommandGroup(replacing: .help) {
                Section("Telemetry") {
                    Button("Telemetry Schema…") { openWindow(id: Self.schemaWindow) }
                }
                
                Section("GitHub") {
                    Button("Bug report form") {
                        NSWorkspace.shared.open(URL(string: "https://github.com/brandon7cc/mac-monitor/issues/new?assignees=Brandon7CC&labels=bug&template=bug_report.md&title=")!)
                    }
                    Button("Feature request form") {
                        NSWorkspace.shared.open(URL(string: "https://github.com/brandon7cc/mac-monitor/issues/new?assignees=Brandon7CC&labels=enhancement&template=feature_request.md&title=")!)
                    }
                }
                
                Section("Want more?") {
                    Button("Email me: `brandon@swiftlydetecting.com`") {
                        NSWorkspace.shared.open(URL(string: "mailto:brandon@swiftlydetecting.com")!)
                    }
                }
            }
            
            CommandGroup(replacing: .sidebar) {
                Text("Table views")
                Toggle(sources: [$processExecSelected, $viewMiniChart], isOn: \.self) {
                    Label("Process execute", systemImage: "checkmark.seal")
                }.disabled(!unifiedViewSelected).keyboardShortcut("1")
                
                Toggle("Unified Endpoint Security", isOn: $unifiedViewSelected)
                    .disabled(!processExecSelected).keyboardShortcut("2")
                
                Divider()
                
                Toggle(sources: [$unifiedViewSelected, $processExecSelected, $viewMiniChart], isOn: \.self) {
                    Label("Default", systemImage: "checkmark.seal")
                }.keyboardShortcut("0")
            }
            
            /// The main window's search field and predicate editor (``EventSearchField``, ``PredicateEditorPane``).
            CommandGroup(after: .sidebar) {
                Button("Predicate Editor") { predicateSearch.toggleEditor(openWindow) }
                    .keyboardShortcut("f", modifiers: [.command, .option])
            }
            CommandGroup(after: .textEditing) {
                Button("Find…") { FindCommand.perform() }
                    .keyboardShortcut("f")
            }
            
            ProcessTreeCommands(mode: $processLineageMode)
            IndicatorCommands(selection: eventSelection)
            
            CommandMenu("Security Extension") {
                Button("System Setting: Full Disk Access") {
                    NSWorkspace.shared.open(SetupRequirements.fullDiskAccessSettings)
                }
                
                Divider()
                
                Button {
                    systemExtensionManager.activateSystemExtension()
                } label: {
                    Label("Install Security Extension", systemImage: "arrow.down.doc.fill")
                }
                
                Button {
                    systemExtensionManager.uninstallSystemExtension()
                } label: {
                    Label("Uninstall Security Extension", systemImage: "arrow.up.doc.fill")
                }
            }
            
            CommandMenu("Export telemetry") {
                Section("JSON (pretty)") {
                    Button("Full system trace") { save(jsonl: false) }
                        .disabled(traceSession.isOpening || traceSession.isSaving)
                    Button("Selected events \(eventSelection.count > 0 ? ": \(eventSelection.count)" : "")") {
                        save(Array(eventSelection), jsonl: false)
                    }
                    .disabled(eventSelection.isEmpty || traceSession.isOpening || traceSession.isSaving)
                }
                
                Divider()
                
                Section("JSONL (lines)") {
                    Button("Full system trace") { save(jsonl: true) }
                        .keyboardShortcut("s", modifiers: .command)
                        .disabled(traceSession.isOpening || traceSession.isSaving)
                    Button("Selected events \(eventSelection.count > 0 ? ": \(eventSelection.count)" : "")") {
                        save(Array(eventSelection), jsonl: true)
                    }
                    .keyboardShortcut("s", modifiers: [.command, .shift])
                    .disabled(eventSelection.isEmpty || traceSession.isOpening || traceSession.isSaving)
                }
            }
        }
        
        /// Settings, as a window rather than a `Settings` scene, which has no toolbar for the sidebar to run under or
        /// for the pane's name and Back and Forward. ⌘, opens it (the app menu's Settings... below).
        Window("Settings", id: Self.settingsWindow) {
            AgentSettingsView(allFilters: $allFilters, eventMaskEnabled: $eventMaskEnabled)
                .environmentObject(systemExtensionManager)
                .environmentObject(predicateSearch)
                .environmentObject(userPrefs)
                .onAppear {
                    ForcedDarkMode.follow()
                    IndicatorStore.shared.connect(systemExtensionManager)
                }
        }
        .windowToolbarStyle(.unified)
        /// Wide enough for Path Muting's search, its grouping, and its inspector beside the table.
        .defaultSize(width: 1000, height: 720)
        /// Resizable down to the sidebar layout's smallest size, as System Settings is.
        .windowResizability(.contentMinSize)
        .commandsRemoved()

        WindowGroup("Event Facts", for: ESMessage.ID.self) { $eventID in
            if let id = eventID {
                AppWrapperForFacts(id: id, allFilters: $allFilters)
                    .environmentObject(systemExtensionManager)
                    .environmentObject(userPrefs)
                    .environment(\.managedObjectContext, systemExtensionManager.coreDataContainer.container.viewContext)
                    /// No minimum width here: one would stand in for the columns' own, letting the window narrow past
                    /// what the process tree and the facts need, and push them off its edge.
                    .frame(minHeight: 400)
            }
        }
        .defaultPosition(.topLeading).defaultSize(width: 1200, height: 900)
        /// Never narrower than its columns.
        .windowResizability(.contentMinSize)
        /// Never the window a trace opens in.
        .handlesExternalEvents(matching: [])
        
        /// An indicator's editor, from Settings > Indicators: a window for each indicator, which Edit brings forward.
        WindowGroup("Indicator", for: IndicatorEditing.self) { $editing in
            if let editing {
                IndicatorEditorWindow(editing: editing) { $editing.wrappedValue = editing.withoutEvents() }
                    .environmentObject(systemExtensionManager)
                    .environmentObject(predicateSearch)
            }
        }
        .defaultSize(width: 1000, height: 900)
        /// Never narrower than the editor's form, and never wider than its widest card.
        .windowResizability(.contentSize)
        /// Never the window a trace opens in.
        .handlesExternalEvents(matching: [])

        /// The predicate editor, popped out of the main window. One window.
        Window("Predicate Editor", id: Self.predicateEditorWindow) {
            PredicateEditorWindow(search: predicateSearch)
        }
        .defaultSize(width: 520, height: 760)
        .handlesExternalEvents(matching: [])
        
        /// Help > Telemetry Schema...: the schema of Mac Monitor's exports, and traces checked against it. One window.
        Window("Telemetry Schema", id: Self.schemaWindow) {
            TelemetrySchemaView()
        }
        .defaultSize(width: 820, height: 720)
        /// Never the window a trace opens in.
        .handlesExternalEvents(matching: [])
    }
    
    /// Open a main window, for a trace opened from the File menu while none is open (the app stays open without one).
    private func showMainWindow() {
        openWindow(id: Self.mainWindow)
    }

    /// Export telemetry: stop recording, then choose a file and save the events to it in the background. The main
    /// window key last shows the save's sheet, and one opens if none is open.
    ///
    /// - Parameters:
    ///   - eventIDs: The selected events, or `nil` for the full trace.
    ///   - jsonl: JSON Lines (`true`) or pretty-printed JSON (`false`).
    private func save(_ eventIDs: [UUID]? = nil, jsonl: Bool) {
        recordingEvents = false
        systemExtensionManager.stopRecordingEvents()
        traceSession.save(eventIDs: eventIDs, jsonl: jsonl, showWindow: showMainWindow)
    }
}
