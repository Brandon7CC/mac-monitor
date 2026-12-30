//
//  PredicateBuilderRowView.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import AppKit


// MARK: - Row view
/// One row of the predicate builder in one view: its handle, the key chooser, the operator menu, and the value. The
/// value is a text field, a YES and NO menu, a set's tokens, a collection menu, a key chooser or nothing, by the
/// operator. `[c]` and `[d]` are at the end of the operator menu, and its title shows them, as `CONTAINS[c]`. Another
/// Key is the last item, in a section of its own: it turns the value into a key chooser for a key of the same kind.
/// With an event picked in the Event menu, the key shows without its `event.<name>.` start (``PredicateEvent``). The
/// view holds the row it shows (``PredicateBuilderRow``), changes it as its controls are used, and sends the editor's
/// action after each change.
final class PredicateBuilderRowView: NSView {
    /// The row it shows.
    var row = PredicateBuilderRow.blank
    /// The row as it was before the key began to change, which each key typed or picked changes afresh. The field
    /// completes each letter to a key path, which may be of another kind, and that mustn't cost the row its operator
    /// or value. Any other edit ends the run.
    var rowBeforeKey: PredicateBuilderRow?
    /// The Mac's collections' names, which the collection menu lists.
    let collections: [String]
    /// The key chooser and its list, which offers key paths and narrows them as a key is typed.
    let completer = KeyPathCompleter()
    /// The key chooser's field.
    var keyField: KeyPathField { completer.field }
    let operatorMenu = NSPopUpButton()
    /// The grip that drags the row.
    let handle = PredicateRowHandle()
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
    private(set) lazy var setField: SetValueField = {
        let field = adopt(SetValueField(), label: "Values")
        field.cell?.wraps = false
        field.cell?.isScrollable = true
        field.chevronClicked = { [weak self] in self?.showValuePicker() }
        field.leftWindow = { [weak self] in self?.valuePopover?.close() }
        return field
    }()
    private(set) lazy var collectionMenu = adopt(NSPopUpButton(), label: "Collection")
    /// The key chooser of a value that's another key, made the first time a row compares with one.
    private(set) lazy var otherKeys: KeyPathCompleter = {
        let completer = KeyPathCompleter()
        configure(completer)
        completer.current = { [weak self] in self?.comparedKey ?? "" }
        completer.picked = { [weak self] in self?.otherKeyPicked($0) }
        _ = adopt(completer.field, label: "Another key")
        return completer
    }()
    /// The other key's field.
    var otherKeyField: KeyPathField { otherKeys.field }
    /// The value picker's popover, while it shows.
    var valuePopover: NSPopover?
    /// Was the set's typing ended to open the picker, so its values get the focus back once it closes?
    var refocusesSet = false
    /// What the key chooser lists.
    var keys: KeyPathChoices { completer.choices }
    /// The key chooser's list, below the field while it shows.
    var keyList: KeyPathList { completer.list }
    /// The widest key chooser among the rows beside it, which this one is as wide as, room allowing, so their
    /// operators line up. `nil` sizes it to its own key path.
    var sharedKeyWidth: CGFloat? {
        didSet { if sharedKeyWidth != oldValue { layoutControls() } }
    }
    /// What a set's token shows for an empty string.
    static let emptyMember = "\"\""
    /// What the last item of the operator menu is called.
    static let anotherKeyTitle = "Another Key"
    /// The options' items at the end of the operator menu.
    private static let optionItems: [(option: NSComparisonPredicate.Options, title: String)] = [
        (.caseInsensitive, "Ignore Case [c]"), (.diacriticInsensitive, "Ignore Accents [d]"),
    ]

    /// - Parameter collections: The Mac's collections' names.
    init(collections: [String]) {
        self.collections = collections
        super.init(frame: NSRect(x: 0, y: 0, width: 360, height: Self.height))
        configure(completer)
        completer.current = { [weak self] in self?.row.key ?? "" }
        completer.picked = { [weak self] in self?.keyPicked($0) }
        /// The options are checked as the row has them, apart from the operator picked.
        (operatorMenu.cell as? NSPopUpButtonCell)?.altersStateOfSelectedItem = false
        addSubview(handle)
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
        showKey()
        refresh()
    }

    /// Show the row's key in the key chooser, without the event's start while an event is picked.
    func showKey() {
        let shownKey = completer.display(row.key)
        if keyField.stringValue != shownKey { keyField.stringValue = shownKey }
    }

    /// Show what follows the key, for the row as it is now: the operator menu for its kind, and the control its
    /// value takes, holding the value.
    func refresh() {
        keyField.toolTip = row.key.isEmpty ? nil : row.key
        fillOperatorMenu()
        let shown = valueView
        for view in subviews where ![keyField, operatorMenu, handle].contains(view) { view.isHidden = view !== shown }
        (shown as? NSTextField)?.textColor = .controlTextColor
        switch row.value {
        case .text(let text):
            if textField.stringValue != text { textField.stringValue = text }
            textField.toolTip = help(for: row.value)
        case .boolean(let isYes):
            booleanMenu.selectItem(at: isYes ? 0 : 1)
        case .set(let members):
            if setMembers != members { setField.objectValue = members }
            setField.toolTip = help(for: row.value)
        case .collection(let name):
            let names = collections.contains(name) || name.isEmpty ? collections : collections + [name]
            collectionMenu.removeAllItems()
            collectionMenu.addItems(withTitles: names)
            collectionMenu.selectItem(withTitle: name)
        case .key(let other):
            otherKeys.choices.scope.kind = row.kind
            let shownKey = otherKeys.display(other)
            if otherKeyField.stringValue != shownKey { otherKeyField.stringValue = shownKey }
            otherKeyField.toolTip = other.isEmpty ? nil : other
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
        case .key: otherKeyField
        case .none: nil
        }
    }

    /// - Parameter value: A text or set value.
    /// - Returns: Its help: the text, or a set's members one a line. `nil` when it's empty.
    private func help(for value: PredicateBuilderRow.Value) -> String? {
        switch value {
        case .text(let text): text.isEmpty ? nil : text
        case .set(let members) where !members.isEmpty:
            members.map { $0.isEmpty ? Self.emptyMember : $0 }.joined(separator: "\n")
        default: nil
        }
    }

    /// The set's members as its tokens hold them.
    var setMembers: [String] {
        (setField.objectValue as? [Any] ?? []).compactMap { $0 as? String }
    }

    /// Fill the operator menu with the operators valid for the row's key
    /// (``PredicateBuilderRow/offeredOperators(event:)``), in groups, then `[c]` and `[d]` for a comparison with text,
    /// then Another Key where the operator takes one. The collections are left out on a Mac with none, unless the row
    /// names one. The row's operator is picked, with its options after its title.
    private func fillOperatorMenu() {
        let menu = NSMenu()
        var group = row.op.group
        let offered = row.offeredOperators(event: pickedEvent).filter {
            $0.shape != .collection || !collections.isEmpty || row.op.shape == .collection
        }
        for op in offered {
            if menu.numberOfItems > 0, op.group != group { menu.addItem(.separator()) }
            group = op.group
            let title = row.title(of: op)
            let item = menu.addItem(withTitle: op == row.op ? title + optionsSuffix : title, action: nil,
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
        if row.offersAnotherKey {
            menu.addItem(.separator())
            let item = menu.addItem(withTitle: Self.anotherKeyTitle, action: nil, keyEquivalent: "")
            item.representedObject = AnotherKeyItem()
            item.state = row.comparesWithKey ? .on : .off
        }
        operatorMenu.menu = menu
        operatorMenu.select(menu.items.first { $0.representedObject as? PredicateBuilderRow.Operator == row.op })
    }

    /// `[c]`, `[d]` or `[cd]` after the operator's title, as the text has them, or nothing.
    private var optionsSuffix: String {
        guard row.takesOptions else { return "" }
        let letters = [(NSComparisonPredicate.Options.caseInsensitive, "c"), (.diacriticInsensitive, "d")]
            .filter { row.options.contains($0.0) }.map(\.1).joined()
        return letters.isEmpty ? "" : "[\(letters)]"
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
            case is AnotherKeyItem:
                row.useAnotherKey(!row.comparesWithKey)
                refresh()
                if row.comparesWithKey { window?.makeFirstResponder(otherKeyField) }
            default: return
            }
            refresh()
        } else if let menu = sender as? NSPopUpButton, menu === valueView {
            row.value = row.op.shape == .collection ? .collection(menu.titleOfSelectedItem ?? "")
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
            setKey(PredicateEvent.wholeKey(keyField.stringValue, event: pickedEvent))
            completer.typed()
        } else if row.comparesWithKey, control === otherKeyField {
            row.setComparedKey(PredicateEvent.wholeKey(otherKeyField.stringValue, event: pickedEvent))
            otherKeys.typed()
        } else if control === valueView {
            let taken = row.setTyped(typedValue)
            (control as? NSTextField)?.textColor = taken ? .controlTextColor : .systemRed
            control.toolTip = taken ? help(for: typedValue) : "Type a number."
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
            completer.ended()
            rowBeforeKey = nil
        } else if row.comparesWithKey, control === otherKeyField {
            otherKeys.ended()
        } else if control === valueView {
            if typedValue != row.value, row.setTyped(typedValue) { changed() }
            refresh()
        }
    }

    /// In the key chooser, the key list's keys (``KeyPathCompleter/command(_:)``). In a set's values, Down Arrow opens
    /// the value picker once the typing ends. Every other key does what it always does.
    func control(_ control: NSControl, textView: NSTextView, doCommandBy selector: Selector) -> Bool {
        if control is SetValueField, selector == #selector(NSResponder.moveDown(_:)) {
            DispatchQueue.main.async { [weak self] in self?.showValuePicker() }
            return true
        }
        if control === keyField { return completer.command(selector) }
        return row.comparesWithKey && control === otherKeyField && otherKeys.command(selector)
    }

    /// Pick a key path, as the list does: the field shows it and the row takes it.
    ///
    /// - Parameter key: The key path.
    func pickKey(_ key: String) {
        completer.pick(key)
    }

    /// A key path picked from the list, which the field shows now.
    ///
    /// - Parameter key: The key path.
    private func keyPicked(_ key: String) {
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
        edited.setKey(key, event: pickedEvent)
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
    func changed() {
        guard let editor, let action = editor.action else { return }
        editor.sendAction(action, to: editor.target)
    }

    /// The editor the row is in, or `nil` before it's in one.
    var editor: NSRuleEditor? {
        var view = superview
        while let current = view, !(current is NSRuleEditor) { view = current.superview }
        return view as? NSRuleEditor
    }
}
