//
//  IndicatorsSettingsView+Chooser.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/11/26.
//

import SwiftUI
import SutroESFramework


// MARK: - New Indicator sheet
/// Shows the New Indicator sheet (``IndicatorChooser``) on Settings > Indicators when Add Indicator or File > New
/// Indicator asks for it (``IndicatorStore/requestChooser(_:)``). A request while the sheet shows only switches its
/// tab, so there's never a second sheet. The request lasts until the sheet closes, so Settings opens on Indicators
/// while it's pending or showing, even when the window kept its view while closed. A request while something else is
/// presented on the window, such as a dialog, is dropped with a beep. Choose opens the editor's window.
struct IndicatorChooserPresenter: ViewModifier {
    /// The tactic a blank starts in: the one Settings > Indicators shows, or `nil`.
    let tactic: Indicator.Tactic?
    @ObservedObject private var store = IndicatorStore.shared
    /// The main window's search, whose queries preview what a recorded event's facts find.
    @EnvironmentObject private var search: EventSearchController
    @Environment(\.openWindow) private var openWindow
    /// The tab the sheet shows, which it remembers.
    @AppStorage(IndicatorChooser.tabKey) private var tab: IndicatorChooser.Tab = .template
    /// The sheet, while it shows, by the tab it opened on.
    @State private var choosing: IndicatorChooser.Tab?
    /// The Settings window, once the pane is in it.
    @State private var window = WindowFinder.Found()

    /// - Parameter content: Settings > Indicators.
    /// - Returns: It, with the sheet.
    func body(content: Content) -> some View {
        content
            .background(WindowFinder(found: window))
            .sheet(item: $choosing) { _ in
                IndicatorChooser(tactic: tactic, model: search.queries) { openWindow(value: $0) }
            }
            /// The publisher sends the request pending as the pane opens, too.
            .onReceive(store.$chooserRequest) { take($0) }
    }

    /// Show the sheet on the tab asked for, or switch the tab of the one showing. The sheet clears the request as it
    /// closes. While something else is presented on the window the sheet can't show, so the request is dropped.
    ///
    /// - Parameter request: The tab asked for, or `nil` for no request.
    private func take(_ request: IndicatorChooser.Tab?) {
        guard let request else { return }
        guard choosing == nil else { return tab = request }
        guard window.window?.attachedSheet == nil else {
            NSSound.beep()
            /// A `@Published` value is sent before it's set, so the request is cleared on the next turn.
            return DispatchQueue.main.async { store.chooserRequest = nil }
        }
        tab = request
        choosing = request
    }
}


// MARK: - Window finder
/// Finds the window a view is in, once it's in one, without changing the view.
private struct WindowFinder: NSViewRepresentable {
    /// Holds the window found, weakly, so reading it never updates a view.
    final class Found {
        weak var window: NSWindow?
    }

    let found: Found

    /// - Parameter context: SwiftUI's context.
    /// - Returns: The view that finds the window.
    func makeNSView(context: Context) -> FinderView {
        FinderView(found: found)
    }

    /// Nothing changes once the view is made.
    ///
    /// - Parameters:
    ///   - view: The view that finds the window.
    ///   - context: SwiftUI's context.
    func updateNSView(_ view: FinderView, context: Context) {}

    /// The view that tells ``Found`` its window.
    final class FinderView: NSView {
        private let found: Found

        /// - Parameter found: Where the window is kept.
        init(found: Found) {
            self.found = found
            super.init(frame: .zero)
        }

        required init?(coder: NSCoder) {
            fatalError("init(coder:) is not used")
        }

        /// Keep the window the view moved into.
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            if let window { found.window = window }
        }
    }
}
