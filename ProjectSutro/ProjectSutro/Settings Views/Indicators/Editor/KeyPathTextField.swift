//
//  KeyPathTextField.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/10/26.
//

import SwiftUI
import AppKit
import SutroESFramework


// MARK: - Key path field
/// A key path to type or pick, with the builder's key list (``KeyPathInput``): a Custom key path, or a key path a
/// step's link compares. Its event's key paths come first in the list. It's as wide as its row gives it, and its text
/// is monospaced. A field just added can take the keyboard as it appears, with its list open.
struct KeyPathTextField: NSViewRepresentable {
    @Binding var text: String
    /// The event whose key paths the list offers first, as `exec`, or `nil`.
    let event: String?
    /// What VoiceOver calls it, and its placeholder.
    var label = "Key path"
    /// Does it take the keyboard as it appears?
    var focuses = false
    /// Told when typing in it ends.
    var ended: () -> Void = {}

    func makeCoordinator() -> KeyPathInput { KeyPathInput(label: label) }

    func makeNSView(context: Context) -> NSTextField {
        let input = context.coordinator
        input.text = text
        if focuses { DispatchQueue.main.async { input.focus() } }
        return input.view
    }

    func updateNSView(_ field: NSTextField, context: Context) {
        let input = context.coordinator
        input.event = event
        input.changed = { text = $0 }
        input.endedEditing = ended
        input.text = text
        field.isEnabled = context.environment.isEnabled
    }

    /// Close the list as the field goes away, so it doesn't stay open for a field that's gone.
    ///
    /// - Parameters:
    ///   - field: The field.
    ///   - input: Its input.
    static func dismantleNSView(_ field: NSTextField, coordinator input: KeyPathInput) {
        input.close()
    }

    /// - Parameters:
    ///   - proposal: The size offered.
    ///   - field: The field.
    ///   - context: The representable's context.
    /// - Returns: As wide as offered, at least 120 points, and as tall as the field.
    func sizeThatFits(_ proposal: ProposedViewSize, nsView field: NSTextField, context: Context) -> CGSize? {
        let offered = proposal.width.flatMap { $0.isFinite ? $0 : nil } ?? 200
        return CGSize(width: max(offered, 120), height: field.fittingSize.height)
    }
}
