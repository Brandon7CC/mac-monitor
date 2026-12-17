//
//  PredicateEventMenu.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/16/26.
//

import SwiftUI
import SutroESFramework


// MARK: - Event menu
/// The Event menu above a predicate field's builder rows: every event the record has by its readable name, then Any
/// event after a separator. It says Choose an event until one is picked. The predicate it writes is
/// `event.<name> != nil`, and the rows after it (``PredicateEvent``).
struct PredicateEventMenu: View {
    /// What the menu says now.
    let choice: PredicateEditorMode.EventChoice
    /// Picks an event, any event, or none.
    let choose: (PredicateEditorMode.EventChoice) -> Void

    var body: some View {
        HStack(spacing: 6) {
            Text("Event").foregroundStyle(.secondary)
            Menu {
                ForEach(PredicateEvent.all, id: \.self) { event in
                    item(PredicateEvent.name(of: event), .event(event))
                }
                Divider()
                item("Any event", .any)
            } label: {
                Text(title)
            }
            .fixedSize()
            .controlSize(.small)
            .accessibilityLabel("Event")
            Spacer(minLength: 0)
        }
    }

    /// What the menu says: the event, Any event, or Choose an event.
    private var title: String {
        switch choice {
        case .unchosen: "Choose an event"
        case .event(let key): PredicateEvent.name(of: key)
        case .any: "Any event"
        }
    }

    /// - Parameters:
    ///   - title: What the item says.
    ///   - value: What picking it chooses.
    /// - Returns: The item, checked while it's what the menu says.
    private func item(_ title: String, _ value: PredicateEditorMode.EventChoice) -> some View {
        Toggle(title, isOn: Binding(get: { choice == value }, set: { _ in choose(value) }))
    }
}
