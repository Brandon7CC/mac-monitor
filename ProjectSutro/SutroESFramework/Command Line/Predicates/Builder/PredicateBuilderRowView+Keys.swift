//
//  PredicateBuilderRowView+Keys.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/16/26.
//

import AppKit


// MARK: - Keys
/// The row's key choosers, which a row's key and a value that is another key share. With an event picked in the Event
/// menu, each shows the event's keys without their start, lists that event's keys, then the process's, the record's
/// and the ancestors', and leaves out other events' (``KeyPathChoices/Scope``).
extension PredicateBuilderRowView {
    /// The operator menu's Another Key item.
    struct AnotherKeyItem: Equatable {}

    /// The event picked in the Event menu above the rows, or `nil` for any event or none.
    var pickedEvent: String? {
        (editor as? PredicateBuilderEditor)?.event
    }

    /// The other key the row compares its key with, or `nil` when it compares with a constant.
    var comparedKey: String? {
        if case .key(let key) = row.value { key } else { nil }
    }

    /// Set a key chooser up for the row: the event whose keys it lists first, as the Event menu picked it or, for
    /// any event, as the rows name it, and the keys as it shows them.
    ///
    /// - Parameter completer: The key chooser.
    func configure(_ completer: KeyPathCompleter) {
        completer.event = { [weak self] in
            self?.pickedEvent ?? KeyPathChoices.event(in: self?.editor?.objectValue as? NSPredicate)
        }
        completer.onlyEvent = { [weak self] in self?.pickedEvent != nil }
        completer.display = { [weak self] in PredicateEvent.shortKey($0, event: self?.pickedEvent) }
    }

    /// A key path picked from the other key's list, which the field shows now.
    ///
    /// - Parameter key: The key path.
    func otherKeyPicked(_ key: String) {
        row.setComparedKey(key)
        rowBeforeKey = nil
        otherKeyField.toolTip = key.isEmpty ? nil : key
        changed()
    }
}
