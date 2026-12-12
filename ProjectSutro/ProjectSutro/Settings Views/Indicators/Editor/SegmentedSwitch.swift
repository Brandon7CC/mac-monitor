//
//  SegmentedSwitch.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/10/26.
//

import SwiftUI
import AppKit


// MARK: - Segmented switch
/// A segmented control whose segments can be off, each with help that says why, as a SwiftUI segmented picker's
/// can't be: the rule's Kind, and a predicate's Builder and Text. The segment picked stays on.
struct SegmentedSwitch<Value: Hashable>: NSViewRepresentable {
    /// Each segment's value and title, in order.
    let segments: [(value: Value, title: String)]
    /// The segment picked.
    let selection: Value
    /// What VoiceOver calls it.
    let label: String
    var controlSize: NSControl.ControlSize = .regular
    /// Is it off while its view is disabled? Builder and Text aren't, so an indicator that can't be changed can still
    /// be read as text.
    var followsEnabled = true
    /// Why a segment can't be picked, or `nil` when it can.
    var refusal: (Value) -> String? = { _ in nil }
    let select: (Value) -> Void

    func makeCoordinator() -> SegmentTarget { SegmentTarget() }

    func makeNSView(context: Context) -> NSSegmentedControl {
        let control = NSSegmentedControl(labels: segments.map(\.title), trackingMode: .selectOne,
                                         target: context.coordinator, action: #selector(SegmentTarget.picked(_:)))
        control.controlSize = controlSize
        if controlSize == .small { control.font = .systemFont(ofSize: NSFont.smallSystemFontSize) }
        control.setAccessibilityLabel(label)
        return control
    }

    func updateNSView(_ control: NSSegmentedControl, context: Context) {
        let values = segments.map(\.value)
        context.coordinator.pick = { index in if values.indices.contains(index) { select(values[index]) } }
        control.isEnabled = !followsEnabled || context.environment.isEnabled
        control.selectedSegment = values.firstIndex(of: selection) ?? -1
        for (index, value) in values.enumerated() {
            let why = value == selection ? nil : refusal(value)
            control.setEnabled(why == nil, forSegment: index)
            control.setToolTip(why, forSegment: index)
        }
    }
}

/// The target of a segmented switch, which hands on the index picked.
@MainActor
final class SegmentTarget: NSObject {
    /// Told the segment picked, by its index.
    var pick: (Int) -> Void = { _ in }

    /// - Parameter control: The control, whose picked segment is shown next.
    @objc func picked(_ control: NSSegmentedControl) {
        pick(control.selectedSegment)
    }
}
