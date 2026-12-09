//
//  ThresholdRuleView.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/9/26.
//

import SwiftUI
import SutroESFramework


// MARK: - Threshold rule
/// A threshold indicator's rule in the editor, to read but not change: its count, window, keys and what follows a
/// tag in a line, then the predicate each event it counts matches. Thresholds are written in the indicators repository
/// and ship in a pack.
struct ThresholdRuleView: View {
    let threshold: IndicatorThreshold

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(threshold.summary + ".").font(.callout).foregroundStyle(.secondary)
            Text(threshold.predicate).font(.system(size: 11, design: .monospaced)).textSelection(.enabled)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }
}
