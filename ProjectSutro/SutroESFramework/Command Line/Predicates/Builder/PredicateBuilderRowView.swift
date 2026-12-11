//
//  PredicateBuilderRowView.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import AppKit


// MARK: - Row view
/// One row of the predicate builder in one view: the key chooser, the operator menu, and the value. The value is a
/// text field, a YES and NO menu, a set's tokens, a collection menu or nothing, by the operator. `[c]` and `[d]` are
/// at the end of the operator menu, and its title shows them, as `contains [c]`. The view holds the row it shows
/// (``PredicateBuilderRow``), changes it as its controls are used, and sends the editor's action after each change.
final class PredicateBuilderRowView: NSView {
    /// The row it shows.
    private(set) var row = PredicateBuilderRow.blank
    /// The row as it was before the key began to change, which each key typed or picked changes afresh. The field
    /// completes each letter to a key path, which may be of another kind, and that mustn't cost the row its operator
    /// or value. Any other edit ends the run.
    private var rowBeforeKey: PredicateBuilderRow?
    /// The Mac's collections' names, which the collection menu lists.
    let collections: [String]
    /// The key chooser, whose list offers key paths and narrows them as a key is typed (``KeyPathList``).
    let keyField = KeyPathField()
    let operatorMenu = NSPopUpButton()
    /// The value's controls, each made the first time a row's value takes it, as an editor makes two views a row.
    private(set) lazy var textField: NSTextField = {
        let field = adopt(NSTextField(), label: "Value")
        field.cell?.isScrollable = true
        return field
    }()
    private(set) lazy var booleanMenu: NSPopUpButton = {
        let menu = adopt(NSPopUpButton(), label: "Value")
        menu.addItems(withTitles: ["YES", "NO"])
        return menu
    }()
    private(set) lazy var setField: NSTokenField = {
        let field = adopt(NSTokenField(), label: "Values")
        field.cell?.wraps = false
        field.cell?.isScrollable = true
        return field
    }()
    private(set) lazy var collectionMenu = adopt(NSPopUpButton(), label: "Collection")
    /// What the key chooser lists.
    let keys = KeyPathChoices()
    /// The key chooser's list, below the field while it shows.
    let keyList = KeyPathList()
    /// What a set's token shows for an empty string.
    static let emptyMember = "\"\""
    /// The options' items at the end of the operator menu.
    private static let optionItems: [(option: NSComparisonPredicate.Options, title: String)] = [
        (.caseInsensitive, "Ignore Case [c]"), (.diacriticInsensitive, "Ignore Accents [d]"),
    ]

    /// - Parameter collections: The Mac's collections' names.
    init(collections: [String]) {
        self.collections = collections
        super.init(frame: NSRect(x: 0, y: 0, width: 360, height: Self.height))
        keyField.cell?.lineBreakMode = .byTruncatingMiddle
        keyField.chevronClicked = { [weak self] in self?.toggleKeyList() }
        keyList.picked = { [weak self] in self?.pickKey($0) }
        /// The options are checked as the row has them, apart from the operator picked.
        (operatorMenu.cell as? NSPopUpButtonCell)?.altersStateOfSelectedItem = false
        _ = adopt(keyField, label: "Key path")
        _ = adopt(operatorMenu, label: "Operator")
        show(row)
    }

    required init?(coder: NSCoder) {
        nil
    }

    /// Make one of the row's controls the view's: labeled, sending its edits here, and in the view.
    ///
    /// - Parameters:
    ///   - control: The control.
    ///   - label: What VoiceOver calls it, and a text field's placeholder.
    /// - Returns: The control.
    private func adopt<Control: NSControl>(_ control: Control, label: String) -> Control {
        control.setAccessibilityLabel(label)
        (control as? NSTextField)?.placeholderString = label
        (control as? NSTextField)?.delegate = self
        control.target = self
        control.action = #selector(picked(_:))
        addSubview(control)
        return control
    }

    /// Show a row, as the editor sets it from a predicate.
    ///
    /// - Parameter row: The row.
    func show(_ row: PredicateBuilderRow) {
        self.row = row
        rowBeforeKey = nil
        if keyField.stringValue != row.key { keyField.stringValue = row.key }
        refresh()
    }

    /// Show what follows the key, for the row as it is now: the operator menu for its kind, and the control its
    /// value takes, holding the value.
    private func refresh() {
        keyField.toolTip = row.key.isEmpty ? nil : row.key
        fillOperatorMenu()
        let shown = valueView
        for view in subviews where view !== keyField && view !== operatorMenu { view.isHidden = view !== shown }
        (shown as? NSTextField)?.textColor = .controlTextColor
        switch row.value {
        case .text(let text):
            if textField.stringValue != text { textField.stringValue = text }
            textField.toolTip = text.isEmpty ? nil : text
        case .boolean(let isYes):
            booleanMenu.selectItem(at: isYes ? 0 : 1)
        case .set(let members):
            if setMembers != members { setField.objectValue = members }
            setField.toolTip = members.isEmpty ? nil : setField.stringValue
        case .collection(let name):
            let names = collections.contains(name) || name.isEmpty ? collections : collections + [name]
            collectionMenu.removeAllItems()
            collectionMenu.addItems(withTitles: names.map { "$" + $0 })
            collectionMenu.selectItem(withTitle: "$" + name)
        case .none:
            break
        }
        layoutControls()
    }

    /// The control that shows the value, or `nil` for a check for `nil`.
    var valueView: NSControl? {
        switch row.value {
        case .text: textField
        case .boolean: booleanMenu
        case .set: setField
        case .collection: collectionMenu
        case .none: nil
        }
    }

    /// The set's members as its tokens hold them.
    private var setMembers: [String] {
        (setField.objectValue as? [Any] ?? []).compactMap { $0 as? String }
    }

    /// Fill the operator menu with the operators offered for the row's kind, in groups, then `[c]` and `[d]` for a
    /// comparison with text. The collections are left out on a Mac with none, unless the row names one. The row's
    /// operator is picked, with its options after its title.
    private func fillOperatorMenu() {
        let menu = NSMenu()
        var group = row.op.group
        let offered = PredicateBuilderRow.operators(for: row.kind).filter {
            $0.shape != .collection || !collections.isEmpty || row.op.shape == .collection
        }
        for op in offered {
            if menu.numberOfItems > 0, op.group != group { menu.addItem(.separator()) }
            group = op.group
            let item = menu.addItem(withTitle: op == row.op ? op.title + optionsSuffix : op.title, action: nil,
                                    keyEquivalent: "")
            item.representedObject = op
            item.state = op == row.op ? .on : .off
        }
        if row.takesOptions {
            menu.addItem(.separator())
            for (option, title) in Self.optionItems {
                let item = menu.addItem(withTitle: title, action: nil, keyEquivalent: "")
                item.representedObject = option
                item.state = row.options.contains(option) ? .on : .off
            }
        }
        operatorMenu.menu = menu
        operatorMenu.select(menu.items.first { $0.representedObject as? PredicateBuilderRow.Operator == row.op })
    }

    /// `[c]`, `[d]` or `[cd]` after the operator's title, as the text has them, or nothing.
    private var optionsSuffix: String {
        guard row.takesOptions else { return "" }
        let letters = [(NSComparisonPredicate.Options.caseInsensitive, "c"), (.diacriticInsensitive, "d")]
            .filter { row.options.contains($0.0) }.map(\.1).joined()
        return letters.isEmpty ? "" : " [\(letters)]"
    }
}


// MARK: - Editing
extension PredicateBuilderRowView: NSTokenFieldDelegate {
    /// A menu's pick: an operator, an option, YES or NO, or a collection. A value's control is the one its row
    /// shows, so the others aren't made to compare with.
    ///
    /// - Parameter sender: The menu.
    @objc private func picked(_ sender: NSControl) {
        if sender === operatorMenu {
            switch operatorMenu.selectedItem?.representedObject {
            case let op as PredicateBuilderRow.Operator: row.setOperator(op, collections: collections)
            case let option as NSComparisonPredicate.Options: row.toggle(option)
            default: return
            }
            refresh()
        } else if let menu = sender as? NSPopUpButton, menu === valueView {
            row.value = row.op.shape == .collection ? .collection(String(menu.titleOfSelectedItem?.dropFirst() ?? ""))
                : .boolean(menu.indexOfSelectedItem == 0)
        } else {
            return
        }
        rowBeforeKey = nil
        changed()
    }

    /// A key or a value typed. A value a key that holds numbers doesn't take isn't written, and shows in red.
    func controlTextDidChange(_ notification: Notification) {
        guard let control = notification.object as? NSControl else { return }
        if control === keyField {
            keys.typed = keyField.stringValue
            setKey(keyField.stringValue)
            showKeyList(selecting: nil)
        } else if control === valueView {
            let taken = row.setTyped(typedValue)
            (control as? NSTextField)?.textColor = taken ? .controlTextColor : .systemRed
            control.toolTip = taken ? (control.stringValue.isEmpty ? nil : control.stringValue) : "Type a number."
            guard taken else { return }
            rowBeforeKey = nil
        } else {
            return
        }
        changed()
    }

    /// The typing ended. A set's last token is read, and a value that wasn't taken gives way to the row's again.
    func controlTextDidEndEditing(_ notification: Notification) {
        guard let control = notification.object as? NSControl else { return }
        if control === keyField {
            keys.typed = ""
            keyList.hide()
            rowBeforeKey = nil
        } else if control === valueView {
            if typedValue != row.value, row.setTyped(typedValue) { changed() }
            refresh()
        }
    }

    /// In the key chooser, Down Arrow shows the list or moves down it, Up Arrow moves up it, Return picks from it,
    /// and Escape closes it. Every other key, and these with no list, do what they always do.
    func control(_ control: NSControl, textView: NSTextView, doCommandBy selector: Selector) -> Bool {
        guard control === keyField else { return false }
        switch selector {
        case #selector(NSResponder.moveDown(_:)):
            if keyList.isShown { keyList.move(by: 1) } else { showKeyList(selecting: row.key) }
        case #selector(NSResponder.moveUp(_:)) where keyList.isShown:
            keyList.move(by: -1)
        case #selector(NSResponder.insertNewline(_:)) where keyList.isShown:
            return keyList.pickSelected()
        case #selector(NSResponder.cancelOperation(_:)) where keyList.isShown:
            keyList.hide()
        default:
            return false
        }
        return true
    }

    /// The chevron: show the key list, with the row's key selected, and type in the field, or close the list.
    private func toggleKeyList() {
        guard !keyList.isShown else { return keyList.hide() }
        if window?.firstResponder !== keyField.currentEditor() { window?.makeFirstResponder(keyField) }
        keys.typed = ""
        showKeyList(selecting: row.key)
    }

    /// Show the key list below the field, its key paths for what's typed, the predicate's event's first.
    ///
    /// - Parameter key: The key path to select, or `nil` for the first.
    private func showKeyList(selecting key: String?) {
        keys.event = KeyPathChoices.event(in: editor?.objectValue as? NSPredicate)
        keyList.show(keys.sections, below: keyField, selecting: key)
    }

    /// A key path picked from the list, which the field then shows.
    ///
    /// - Parameter key: The key path.
    func pickKey(_ key: String) {
        keyField.stringValue = key
        keyField.currentEditor()?.selectedRange = NSRange(location: key.utf16.count, length: 0)
        setKey(key)
        rowBeforeKey = nil
        changed()
    }

    /// Set the row's key, from the row as it was before the key began to be typed.
    ///
    /// - Parameter key: The key path typed or picked.
    private func setKey(_ key: String) {
        var edited = rowBeforeKey ?? row
        rowBeforeKey = edited
        edited.setKey(key)
        row = edited
        refresh()
    }

    /// The value as the shown control holds it: its text, or a set's members.
    private var typedValue: PredicateBuilderRow.Value {
        valueView is NSTokenField ? .set(setMembers) : .text(valueView?.stringValue ?? "")
    }

    func tokenField(_ tokenField: NSTokenField, displayStringForRepresentedObject representedObject: Any) -> String? {
        (representedObject as? String).map { $0.isEmpty ? Self.emptyMember : $0 }
    }

    func tokenField(_ tokenField: NSTokenField, editingStringForRepresentedObject representedObject: Any) -> String? {
        (representedObject as? String).map { $0.isEmpty ? Self.emptyMember : $0 }
    }

    func tokenField(_ tokenField: NSTokenField, representedObjectForEditing editingString: String) -> Any? {
        editingString == Self.emptyMember ? "" : editingString
    }

    /// Tell the editor the row changed, by sending its action, which reads the editor's predicate again.
    private func changed() {
        guard let editor, let action = editor.action else { return }
        editor.sendAction(action, to: editor.target)
    }

    /// The editor the row is in, or `nil` before it's in one.
    private var editor: NSRuleEditor? {
        var view = superview
        while let current = view, !(current is NSRuleEditor) { view = current.superview }
        return view as? NSRuleEditor
    }
}
