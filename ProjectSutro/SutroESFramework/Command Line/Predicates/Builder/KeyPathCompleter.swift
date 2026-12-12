//
//  KeyPathCompleter.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/10/26.
//

import AppKit


// MARK: - Key path completer
/// A key path field and its key list, as the builder's rows and the editor's other key path fields share them. The
/// chevron and Down Arrow show the list with the field's key selected, typing narrows it, Up and Down Arrow move
/// through it, Return picks, and Escape closes it. The field's delegate hands it what's typed and the keys pressed.
final class KeyPathCompleter {
    let field = KeyPathField()
    /// What the list offers.
    let choices = KeyPathChoices()
    let list = KeyPathList()
    /// The event whose key paths come first, asked each time the list shows.
    var event: () -> String? = { nil }
    /// The key path the list selects when it opens from the chevron or Down Arrow.
    var current: () -> String = { "" }
    /// Told a key path was picked, once the field shows it.
    var picked: (String) -> Void = { _ in }

    init() {
        field.cell?.lineBreakMode = .byTruncatingMiddle
        field.chevronClicked = { [weak self] in self?.toggle() }
        list.picked = { [weak self] in self?.pick($0) }
    }

    /// The field's text changed: narrow the list to it.
    func typed() {
        choices.typed = field.stringValue
        show(selecting: nil)
    }

    /// The field's typing ended: close the list.
    func ended() {
        choices.typed = ""
        list.hide()
    }

    /// Down Arrow shows the list or moves down it, Up Arrow moves up it, Return picks from it, and Escape closes
    /// it. Every other key, and these with no list, do what they always do.
    ///
    /// - Parameter selector: The command the field's text view was asked to do.
    /// - Returns: Whether it was done here.
    func command(_ selector: Selector) -> Bool {
        switch selector {
        case #selector(NSResponder.moveDown(_:)):
            if list.isShown { list.move(by: 1) } else { show(selecting: current()) }
        case #selector(NSResponder.moveUp(_:)) where list.isShown:
            list.move(by: -1)
        case #selector(NSResponder.insertNewline(_:)) where list.isShown:
            return list.pickSelected()
        case #selector(NSResponder.cancelOperation(_:)) where list.isShown:
            list.hide()
        default:
            return false
        }
        return true
    }

    /// The chevron: show the list, with the field's key selected, and type in the field, or close the list.
    func toggle() {
        guard !list.isShown else { return list.hide() }
        if field.window?.firstResponder !== field.currentEditor() { field.window?.makeFirstResponder(field) }
        choices.typed = ""
        show(selecting: current())
    }

    /// Show the list below the field, its key paths for what's typed, the event's first.
    ///
    /// - Parameter key: The key path to select, or `nil` for the first.
    func show(selecting key: String?) {
        choices.event = event()
        list.show(choices.sections, below: field, selecting: key)
    }

    /// Show a key path in the field, with the insertion point after it, and say it was picked.
    ///
    /// - Parameter key: The key path.
    func pick(_ key: String) {
        field.stringValue = key
        field.currentEditor()?.selectedRange = NSRange(location: key.utf16.count, length: 0)
        picked(key)
    }
}
