//
//  PredicateField.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/9/26.
//

import SwiftUI
import SutroESFramework


// MARK: - Predicate field
/// The one place the indicator editor edits a predicate: a rule on one event's, a sequence's step's or a threshold's.
/// A switch shows the builder or the text, with what comes first in its row, such as Choose Representative Event, to
/// its left. The builder is offered for a predicate it shows exactly, and opens when it does. The text is the predicate
/// editor's text view, colored and completed for an indicator, with the Mac's collections. Each is as tall as its
/// rows or its lines as they wrap, from one row or a few lines up to a limit, and scrolls past it. Each field has its
/// own editor, and while it's disabled it takes no clicks, though its switch still shows the text.
struct PredicateField<Leading: View>: View {
    @Binding var text: String
    /// The Mac's collections, whose `$name` it colors and completes after `IN`, and which the builder offers.
    let collections: IndicatorCollections
    /// The tallest the text gets, in points. The builder gets taller, to 2.2 times it.
    var height: CGFloat = 140
    /// What its top row shows before the switch.
    let leading: Leading

    @StateObject private var editor = PredicateEditorController()
    @StateObject private var state: PredicateFieldState
    /// How wide the field is, which the text's wrapped lines are measured at.
    @State private var width: CGFloat = 0
    @Environment(\.isEnabled) private var isEnabled

    /// - Parameters:
    ///   - text: The predicate.
    ///   - collections: The Mac's collections.
    ///   - height: The tallest the text gets, in points.
    ///   - leading: What its top row shows before the switch.
    init(text: Binding<String>, collections: IndicatorCollections, height: CGFloat = 140,
         @ViewBuilder leading: () -> Leading) {
        (_text, self.collections, self.height, self.leading) = (text, collections, height, leading())
        _state = StateObject(wrappedValue: PredicateFieldState(text: text.wrappedValue))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                leading
                if state.mode.mode == .text, let refusal = state.mode.refusal?.description {
                    Text(refusal)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                        .help(refusal)
                }
                Spacer(minLength: 0)
                PredicateModeSwitch(mode: state.mode.mode, refusal: state.mode.refusal?.description) {
                    state.mode.select($0, text: text)
                }
                .fixedSize()
            }
            editorView
                .frame(maxWidth: .infinity)
                .background(GeometryReader { proxy in
                    Color.clear
                        .onAppear { width = proxy.size.width }
                        .onChange(of: proxy.size.width) { width = $0 }
                })
                .clipShape(RoundedRectangle(cornerRadius: 6))
                .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(.separator))
                .allowsHitTesting(isEnabled)
            if state.mode.mode == .text {
                Text("Tab completes a key or moves to the next field.").font(.caption).foregroundStyle(.secondary)
            }
        }
        .onChange(of: text) { state.mode.textChanged($0) }
    }

    /// The builder or the text, as the switch says, each as tall as what it shows within its limits.
    @ViewBuilder private var editorView: some View {
        switch state.mode.mode {
        case .builder:
            PredicateBuilderView(text: $text, state: state, collections: collections.names)
                .frame(height: min(max(state.builderHeight, state.oneRow), height * 2.2))
        case .text:
            let line = PredicateTextLines.self
            PredicateTextView(text: $text, editor: editor, audience: .indicator, collections: collections)
                .frame(height: min(max(line.height(of: text, width: width), 3 * line.height + line.padding), height))
        }
    }
}

extension PredicateField where Leading == EmptyView {
    /// - Parameters:
    ///   - text: The predicate.
    ///   - collections: The Mac's collections.
    ///   - height: The tallest the text gets, in points.
    init(text: Binding<String>, collections: IndicatorCollections, height: CGFloat = 140) {
        self.init(text: text, collections: collections, height: height) { EmptyView() }
    }
}


/// The predicate text's line height, what the text view adds above and below its lines, and how tall its lines are
/// once they wrap.
private enum PredicateTextLines {
    static let height = NSLayoutManager().defaultLineHeight(for: PredicateSyntax.font)
    static let padding: CGFloat = 18
    /// What the text view's line numbers, its text's insets and its line padding take from its width.
    static let margins: CGFloat = 32 + 2 * 4 + 2 * 5

    /// - Parameters:
    ///   - text: The predicate.
    ///   - width: The field's width, or 0 before it's known.
    /// - Returns: How tall the text view is with every line of it showing, its lines wrapped at that width, and each
    ///   newline's line counted on its own before the width is known.
    static func height(of text: String, width: CGFloat) -> CGFloat {
        guard width > margins else {
            return CGFloat(text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).count) * height
                + padding
        }
        let storage = NSTextStorage(string: text, attributes: [.font: PredicateSyntax.font])
        let layout = NSLayoutManager()
        let container = NSTextContainer(size: CGSize(width: width - margins, height: .greatestFiniteMagnitude))
        layout.addTextContainer(container)
        storage.addLayoutManager(layout)
        layout.ensureLayout(for: container)
        return ceil(layout.usedRect(for: container).height) + padding
    }
}


// MARK: - Field state
/// A predicate field's mode, made once as the field first opens, and how tall the builder's rows are.
@MainActor
final class PredicateFieldState: ObservableObject {
    @Published var mode: PredicateEditorMode
    @Published var builderHeight: CGFloat = 0
    /// How tall the builder is with one row, its least.
    @Published var oneRow: CGFloat = 30

    /// - Parameter text: The predicate as the field opens.
    init(text: String) {
        mode = PredicateEditorMode(text: text)
    }
}
