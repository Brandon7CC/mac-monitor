//
//  PredicateBuilderView.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/9/26.
//

import SwiftUI
import AppKit
import SutroESFramework


// MARK: - Builder
/// A predicate field's builder: `NSPredicateEditor` with the builder's row templates, scrolling inside the field. It
/// loads the mode's predicate each time the mode asks, and hands each edit to the mode, which says what text to write.
/// A row dragged to another place is an edit too. Rows move only while the field is enabled. A set row's value picker
/// offers the Mac's collections and the trace's values (``EnvironmentValues/predicateSeenValues``).
struct PredicateBuilderView: NSViewRepresentable {
    @Binding var text: String
    @ObservedObject var state: PredicateFieldState
    /// The Mac's collections, which a row's collection menu lists by name.
    let collections: IndicatorCollections

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeNSView(context: Context) -> NSScrollView {
        let editor = PredicateBuilder.editor(collections: collections.names)
        editor.target = context.coordinator
        editor.action = #selector(Coordinator.edited(_:))
        editor.setAccessibilityLabel("Predicate builder")
        let scrollView = NSScrollView()
        scrollView.hasVerticalScroller = true
        scrollView.hasHorizontalScroller = true
        scrollView.autohidesScrollers = true
        scrollView.borderType = .noBorder
        scrollView.drawsBackground = false
        scrollView.documentView = editor
        state.editor = editor
        /// The editor is as wide as the field, or wider for rows deep in groups, so it's fitted as the field resizes.
        scrollView.contentView.postsFrameChangedNotifications = true
        NotificationCenter.default.addObserver(context.coordinator, selector: #selector(Coordinator.resized(_:)),
                                               name: NSView.frameDidChangeNotification, object: scrollView.contentView)
        return scrollView
    }

    func updateNSView(_ scrollView: NSScrollView, context: Context) {
        context.coordinator.parent = self
        if let editor = scrollView.documentView as? PredicateBuilderEditor {
            editor.reorders = context.environment.isEnabled
            editor.event = state.mode.event
            editor.isEditable = state.mode.eventChoice != .unchosen
            let seen = context.environment.predicateSeenValues
            editor.valueSource = PredicateValueSource(collections: collections) { await seen?($0) }
        }
        guard let editor = scrollView.documentView as? NSPredicateEditor,
              context.coordinator.generation != state.mode.generation else { return }
        context.coordinator.generation = state.mode.generation
        let shown = PredicateBuilder.show(state.mode.loaded, in: editor)
        context.coordinator.fit(editor)
        if !shown {
            let state = state
            DispatchQueue.main.async { state.mode.failed() }
        }
    }

    @MainActor
    final class Coordinator: NSObject {
        var parent: PredicateBuilderView
        /// The mode's generation the editor last loaded.
        var generation = 0

        init(_ parent: PredicateBuilderView) {
            self.parent = parent
        }

        /// A row was edited, added or removed. The editor reads its predicate from the rows again, and the mode
        /// says what text to write, if any.
        ///
        /// - Parameter editor: The editor.
        @objc func edited(_ editor: NSPredicateEditor) {
            editor.reloadPredicate()
            fit(editor)
            if let text = parent.state.mode.edited(editor.objectValue as? NSPredicate) { parent.text = text }
        }

        /// The field resized.
        ///
        /// - Parameter notification: The scroll view's clip view's frame change.
        @objc func resized(_ notification: Notification) {
            guard let editor = (notification.object as? NSClipView)?.documentView as? NSPredicateEditor else { return }
            fit(editor)
        }

        /// Size the editor to its rows, as wide as the field or as its deepest rows need, line up the operators of
        /// rows beside each other, and size the field to the editor.
        ///
        /// - Parameter editor: The editor.
        func fit(_ editor: NSPredicateEditor) {
            guard let scrollView = editor.enclosingScrollView else { return }
            let height = CGFloat(editor.numberOfRows) * editor.rowHeight
            /// A change of width moves each row's buttons, so the rows are measured again once.
            for _ in 0..<2 {
                let width = max(scrollView.contentSize.width, PredicateBuilder.width(of: editor).rounded(.up))
                guard editor.frame.size != NSSize(width: width, height: height) else { break }
                editor.setFrameSize(NSSize(width: width, height: height))
            }
            /// An overlay scroller hides until a scroll starts, so rows wider than the field get one that stays.
            let wide = editor.frame.width > scrollView.contentSize.width
            let style = wide ? .legacy : NSScroller.preferredScrollerStyle
            if scrollView.scrollerStyle != style { scrollView.scrollerStyle = style }
            let scrolls = wide && scrollView.scrollerStyle == .legacy
            let fitted = height + 2 + (scrolls ? NSScroller.scrollerWidth(for: .regular, scrollerStyle: .legacy) : 0)
            PredicateBuilder.alignKeys(in: editor)
            /// SwiftUI may be laying out the field as it resizes, so the field's height changes after.
            let (state, oneRow) = (parent.state, editor.rowHeight + 2)
            DispatchQueue.main.async {
                if state.builderHeight != fitted { state.builderHeight = fitted }
                if state.oneRow != oneRow { state.oneRow = oneRow }
            }
        }
    }
}


// MARK: - Trace values
extension EnvironmentValues {
    /// Counts the values the trace has at a key path, for a set row's value picker, or `nil` with no trace.
    @Entry var predicateSeenValues: ((String) async -> [SeenValues.Value]?)? = nil
}


// MARK: - Builder and Text switch
/// The switch between a predicate field's builder and its text. Builder is off while the builder can't show the
/// text, and its help says why. It stays on in a field that's disabled, so a predicate that can't be changed can
/// still be read as text.
struct PredicateModeSwitch: View {
    let mode: PredicateEditorMode.Mode
    /// Why the builder can't show the text, or `nil` when it can.
    let refusal: String?
    let select: (PredicateEditorMode.Mode) -> Void

    var body: some View {
        SegmentedSwitch(segments: [(.builder, "Builder"), (.text, "Text")], selection: mode,
                        label: "Predicate editor", controlSize: .small, followsEnabled: false,
                        refusal: { $0 == .builder ? refusal : nil }, select: select)
    }
}
