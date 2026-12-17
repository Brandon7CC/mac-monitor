//
//  PredicateBuilderRowView+Keys.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/16/26.
//

import AppKit


// MARK: - Keys
/// The row's key chooser. With an event picked in the Event menu, it shows the event's keys without their start, lists
/// that event's keys, then the process's, the record's and the ancestors', and leaves out other events'
/// (``KeyPathChoices/Scope``).
extension PredicateBuilderRowView {
    /// The event picked in the Event menu above the rows, or `nil` for any event or none.
    var pickedEvent: String? {
        (editor as? PredicateBuilderEditor)?.event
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
}
