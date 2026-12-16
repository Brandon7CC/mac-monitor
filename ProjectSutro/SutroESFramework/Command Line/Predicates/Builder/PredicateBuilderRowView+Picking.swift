//
//  PredicateBuilderRowView+Picking.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/15/26.
//

import AppKit


// MARK: - Value picker
/// A set row's value picker (``ValuePicker``), in a popover under its values, opened by the chevron or Down Arrow.
/// Each pick is written to the row as it's made, and a collection picked takes the set's place.
extension PredicateBuilderRowView: NSPopoverDelegate {
    /// Open the value picker. Typing in the set ends first, so its last token is read, and the set's values have the
    /// focus again once the picker closes. Typing elsewhere, such as in the indicator's name, is left alone. Not while
    /// the builder can't be changed, or the picker shows.
    func showValuePicker() {
        let changes = (editor as? PredicateBuilderEditor)?.movesRows ?? editor?.isEditable
        guard valuePopover == nil, changes != false, let window = setField.window else { return }
        refocusesSet = setField.isTyping
        if refocusesSet { window.makeFirstResponder(nil) }
        guard case .set(let members) = row.value else { return }
        let source = (editor as? PredicateBuilderEditor)?.valueSource
        let model = ValuePickerModel(keyPath: row.key, members: members,
                                     takesNumbersOnly: PredicateBuilderRow.kind(of: row.key) == .number)
        let fitting = row.kind == .string ? source?.collections(fitting: row.key) ?? [] : []
        let picker = ValuePicker(model: model, collections: fitting, seen: source?.seen)
        picker.changed = { [weak self] in self?.pickMembers($0) }
        picker.pickedCollection = { [weak self] in self?.pickCollection($0) }
        let popover = NSPopover()
        popover.behavior = .transient
        popover.contentViewController = picker
        popover.delegate = self
        picker.close = { [weak popover] in popover?.performClose(nil) }
        valuePopover = popover
        popover.show(relativeTo: setField.bounds, of: setField, preferredEdge: setField.isFlipped ? .maxY : .minY)
    }

    /// The picker closed.
    ///
    /// - Parameter notification: The popover's notification.
    func popoverDidClose(_ notification: Notification) {
        valuePopover = nil
        guard refocusesSet, case .set = row.value else { return }
        setField.window?.makeFirstResponder(setField)
    }

    /// Set the set's values, as the picker has them.
    ///
    /// - Parameter members: The values, in order.
    func pickMembers(_ members: [String]) {
        guard case .set = row.value, row.setTyped(.set(members)) else { return }
        rowBeforeKey = nil
        refresh()
        changed()
    }

    /// Make the row compare with a collection, `IN $name`, or `NOT IN $name` for a set inside `NOT`.
    ///
    /// - Parameter name: The collection's name.
    func pickCollection(_ name: String) {
        guard let op = PredicateBuilderRow.operators.first(where: {
            $0.shape == .collection && $0.negated == row.op.negated
        }) else { return }
        row.setOperator(op, collections: collections)
        row.value = .collection(name)
        rowBeforeKey = nil
        refresh()
        changed()
    }
}
