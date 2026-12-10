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
/// A switch shows the builder or the text. The builder is offered for a predicate it shows exactly, and opens when
/// it does. The text is the predicate editor's text view, colored and completed for an indicator, with the Mac's
/// collections. Each field has its own editor, and while it's disabled it takes no clicks.
struct PredicateField: View {
    @Binding var text: String
    /// The Mac's collections, whose `$name` it colors and completes after `IN`, and which the builder offers.
    let collections: IndicatorCollections
    /// How tall it is, in points. The builder grows to fit its rows.
    var height: CGFloat = 140

    @StateObject private var editor = PredicateEditorController()
    @StateObject private var state: PredicateFieldState
    @Environment(\.isEnabled) private var isEnabled

    /// - Parameters:
    ///   - text: The predicate.
    ///   - collections: The Mac's collections.
    ///   - height: How tall it is, in points.
    init(text: Binding<String>, collections: IndicatorCollections, height: CGFloat = 140) {
        (_text, self.collections, self.height) = (text, collections, height)
        _state = StateObject(wrappedValue: PredicateFieldState(text: text.wrappedValue))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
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
                .clipShape(RoundedRectangle(cornerRadius: 6))
                .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(.separator))
                .allowsHitTesting(isEnabled)
        }
        .onChange(of: text) { state.mode.textChanged($0) }
    }

    /// The builder or the text, as the switch says.
    @ViewBuilder private var editorView: some View {
        switch state.mode.mode {
        case .builder:
            PredicateBuilderView(text: $text, state: state, collections: collections.names)
                .frame(height: min(max(state.builderHeight, height), height * 2.2))
        case .text:
            PredicateTextView(text: $text, editor: editor, audience: .indicator, collections: collections)
                .frame(height: height)
        }
    }
}


// MARK: - Field state
/// A predicate field's mode, made once as the field first opens, and how tall the builder's rows are.
@MainActor
final class PredicateFieldState: ObservableObject {
    @Published var mode: PredicateEditorMode
    @Published var builderHeight: CGFloat = 0

    /// - Parameter text: The predicate as the field opens.
    init(text: String) {
        mode = PredicateEditorMode(text: text)
    }
}
