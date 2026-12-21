//
//  ThresholdFields.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/9/26.
//

import SwiftUI
import SutroESFramework


// MARK: - Threshold fields
/// A threshold's settings, as rows of the Rule card under Kind: Matches, Within, Count per, and a switch for Suppress
/// after a tag, with how long on the row below while it's on. Each is kept within a threshold's limits. The predicate
/// each event it counts matches has a section of its own, Each event matches.
struct ThresholdFields: View {
    /// What the Matches row is called, and its number for VoiceOver.
    private static let matches = "Matches"
    @Binding var draft: IndicatorRuleDraft
    let context: RuleContext

    var body: some View {
        Group {
            LabeledContent(Self.matches) {
                NumberField(title: Self.matches, value: $draft.threshold.matches,
                            range: IndicatorThreshold.Limits.matches)
            }
            WithinField(window: $draft.thresholdWithin, limits: IndicatorThreshold.Limits.within)
            ScopePicker(draft: $draft, list: .threshold, event: KeyPathChoices.event(inText: draft.threshold.predicate))
            Toggle("Suppress after a tag", isOn: $draft.suppresses).toggleStyle(.switch)
            if draft.suppresses {
                WithinField(title: "For", window: $draft.thresholdSuppress, limits: IndicatorThreshold.Limits.suppress)
            }
        }
        .disabled(!context.canChange)
    }
}
