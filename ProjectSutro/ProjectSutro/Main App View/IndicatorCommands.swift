//
//  IndicatorCommands.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/11/26.
//

import SwiftUI
import SutroESFramework


// MARK: - File menu: new indicator
/// The File menu's indicator items, after the new items. New Indicator opens Settings > Indicators with the New
/// Indicator sheet (``IndicatorChooser``). New Indicator from Event (Option-Command-N) opens a new indicator's editor
/// with Start from an Event on the main window's selected events. With two to eight selected it names a sequence and
/// the count. It's off with none selected or more than eight. Both are off while the Mac's indicators can't be
/// changed.
struct IndicatorCommands: Commands {
    /// The main window's selected events.
    let selection: Set<UUID>
    @ObservedObject var store = IndicatorStore.shared
    @Environment(\.openWindow) private var openWindow

    var body: some Commands {
        CommandGroup(after: .newItem) {
            Divider()
            Button("New Indicator…") {
                store.requestChooser(nil)
                openWindow(id: ProjectSutroApp.settingsWindow)
            }
            .disabled(!store.canChangeIndicators)
            Button(EventMenuAction.newIndicatorTitle(selection.count)) {
                openWindow(value: IndicatorEditing.new(Indicator.new(), events: Array(selection)))
            }
            .keyboardShortcut("n", modifiers: [.command, .option])
            .disabled(selection.isEmpty || selection.count > IndicatorSequence.Limits.steps.upperBound
                      || !store.canChangeIndicators)
        }
    }
}
