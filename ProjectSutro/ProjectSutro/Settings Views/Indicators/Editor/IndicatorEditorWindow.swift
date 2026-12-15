//
//  IndicatorEditorWindow.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/10/26.
//

import SwiftUI
import SutroESFramework


// MARK: - Editor window
/// What an indicator editor's window shows: the editor for what Settings > Indicators opened, with the Mac's
/// collections and whether its indicators may change as they are now. Add Indicator opens a window each time, and Edit
/// brings forward the window already editing that indicator, if one is.
struct IndicatorEditorWindow: View {
    /// What the window opened.
    let editing: IndicatorEditing
    /// Keeps the window's value without its events once Start from an Event has opened with them.
    let openedEvents: () -> Void
    @ObservedObject private var store = IndicatorStore.shared
    /// The main window's search, whose queries preview what the indicator finds.
    @EnvironmentObject private var search: EventSearchController
    @EnvironmentObject private var manager: EndpointSecurityManager

    var body: some View {
        let canChange = store.canChangeIndicators
        IndicatorEditor(indicator: editing.indicator, model: search.queries, collections: store.collections,
                        canChange: canChange, runs: store.engine.runs, isShipped: store.isShipped, set: store.set,
                        save: { indicator, finished in
                            store.save(indicator, from: editing.original) { reason in
                                /// The editor shows a refusal, so Settings doesn't show it again.
                                if reason != nil { store.engine.failure = nil }
                                finished(reason)
                            }
                        },
                        delete: !editing.isNew && canChange ? { store.delete($0) } : nil,
                        about: editing.isNew ? nil : IndicatorAbout(editing.indicator, baseline: store.engine.baseline,
                                                                    pack: store.engine.pack,
                                                                    collections: store.collections),
                        events: editing.events, openedEvents: openedEvents, source: editing.source)
            .onAppear {
                ForcedDarkMode.follow()
                /// A window restored as Mac Monitor opens may be the first to need the Mac's indicators.
                store.connect(manager)
            }
    }
}
