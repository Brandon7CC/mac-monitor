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
/// It's the predicate editor's text view, colored and completed for an indicator, with the Mac's collections. Each
/// field has its own editor, and while it's disabled it takes no clicks.
struct PredicateField: View {
    @Binding var text: String
    /// The Mac's collections, whose `$name` it colors and completes after `IN`.
    let collections: IndicatorCollections
    /// How tall it is, in points.
    var height: CGFloat = 140

    @StateObject private var editor = PredicateEditorController()
    @Environment(\.isEnabled) private var isEnabled

    var body: some View {
        PredicateTextView(text: $text, editor: editor, audience: .indicator, collections: collections)
            .frame(height: height)
            .clipShape(RoundedRectangle(cornerRadius: 6))
            .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(.separator))
            .allowsHitTesting(isEnabled)
    }
}
