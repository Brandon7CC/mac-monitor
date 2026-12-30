//
//  KeyPathInput.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/10/26.
//

import AppKit


// MARK: - Key path input
/// A key path field on its own, with the builder's key list (``KeyPathCompleter``), for the indicator editor's other
/// key paths: a sequence's or threshold's Custom key paths, and a step's links. Its event's key paths come first in
/// the list. It says each change of its text, and when typing in it ends.
@MainActor
public final class KeyPathInput: NSObject, NSTextFieldDelegate {
    /// The field's key chooser.
    let completer = KeyPathCompleter()
    /// The field, to put in a view.
    public var view: NSTextField { completer.field }
    /// The event whose key paths the list offers first, as `exec`, or `nil`.
    public var event: String?
    /// Told the text each time it changes, typed or picked.
    public var changed: (String) -> Void = { _ in }
    /// Told when typing in the field ends.
    public var endedEditing: () -> Void = {}

    /// - Parameter label: What VoiceOver calls the field, and its placeholder.
    public init(label: String) {
        super.init()
        let field = completer.field
        field.placeholderString = label
        field.setAccessibilityLabel(label)
        field.bezelStyle = .roundedBezel
        field.font = .monospacedSystemFont(ofSize: NSFont.systemFontSize, weight: .regular)
        field.delegate = self
        field.setContentHuggingPriority(.defaultLow, for: .horizontal)
        field.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        completer.event = { [weak self] in self?.event }
        /// An array's size is a key of the builder's rows. A link or a threshold compares keys, not sizes.
        completer.choices.scope.counts = false
        completer.current = { [weak field] in field?.stringValue ?? "" }
        completer.picked = { [weak self] key in
            self?.view.toolTip = key.isEmpty ? nil : key
            self?.changed(key)
        }
    }

    /// The key path shown. Setting it doesn't say it changed.
    public var text: String {
        get { view.stringValue }
        set {
            guard view.stringValue != newValue else { return }
            view.stringValue = newValue
            view.toolTip = newValue.isEmpty ? nil : newValue
        }
    }

    /// Type in the field, and show the list with its key selected.
    public func focus() {
        guard let window = view.window, window.makeFirstResponder(view) else { return }
        completer.show(selecting: view.stringValue)
    }

    /// Close the list, as the field leaves its window.
    public func close() {
        completer.ended()
    }

    /// A key typed, which narrows the list.
    ///
    /// - Parameter notification: The field's change.
    public func controlTextDidChange(_ notification: Notification) {
        view.toolTip = view.stringValue.isEmpty ? nil : view.stringValue
        changed(view.stringValue)
        completer.typed()
    }

    /// Typing ended, which closes the list.
    ///
    /// - Parameter notification: The field's end of editing.
    public func controlTextDidEndEditing(_ notification: Notification) {
        completer.ended()
        endedEditing()
    }

    /// The list's keys: Down and Up Arrow, Return and Escape (``KeyPathCompleter/command(_:)``).
    ///
    /// - Parameters:
    ///   - control: The field.
    ///   - textView: Its text view.
    ///   - commandSelector: The command.
    /// - Returns: Whether the list took it.
    public func control(_ control: NSControl, textView: NSTextView, doCommandBy commandSelector: Selector) -> Bool {
        completer.command(commandSelector)
    }
}
