//
//  ThresholdFields.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/9/26.
//

import SwiftUI
import SutroESFramework


// MARK: - Threshold fields
/// A threshold indicator's rule in the editor: a Threshold section with Matches, Within, Counted by and Suppress after
/// a tag, each kept within a threshold's limits. Then the predicate each event it counts matches, under Each event
/// matches.
struct ThresholdFields: View {
    /// What the Matches row is called, and its number for VoiceOver.
    private static let matches = "Matches"
    @Binding var draft: IndicatorRuleDraft
    let context: RuleContext

    var body: some View {
        Section("Threshold") {
            LabeledContent(Self.matches) {
                NumberField(title: Self.matches, value: $draft.threshold.matches,
                            range: IndicatorThreshold.Limits.matches)
            }
            WithinField(window: $draft.thresholdWithin, limits: IndicatorThreshold.Limits.within)
            KeyPathList(draft: $draft, list: .threshold)
            WithinField(title: "Suppress after a tag", window: $draft.thresholdSuppress,
                        limits: IndicatorThreshold.Limits.suppress, isOn: $draft.suppresses)
        }
        .disabled(!context.canChange)
        RulePredicateSection(title: "Each event matches", target: .threshold, draft: $draft, context: context)
    }
}
