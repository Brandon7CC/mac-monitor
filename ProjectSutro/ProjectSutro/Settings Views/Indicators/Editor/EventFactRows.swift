//
//  EventFactRows.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/11/26.
//

import SwiftUI
import CoreData
import SutroESFramework


// MARK: - Facts
/// One event's facts to keep, a row each (``EventFactRow``): the hand list's first, then More Facts folded. Each
/// ticked fact is one condition. Last, what the ticked facts find among the main window's events, and whether that
/// includes the event they came from.
struct EventFactRows: View {
    @Binding var facts: IndicatorFactSet
    /// The event they came from, which the preview says it includes.
    let source: NSManagedObjectID?
    let model: EventQueryModel?
    let collections: IndicatorCollections
    /// Does it end with its preview? A sequence's steps share one.
    var showsPreview = true
    /// The indicators that may already mark what the facts find, or `nil` for none.
    var overlap: PreviewOverlap?

    var body: some View {
        let more = facts.facts.indices.filter { facts.facts[$0].isMore }
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline) {
                Text("Keep from this event").font(.headline)
                Spacer()
                Text("Each fact you tick becomes one condition.").font(.caption).foregroundStyle(.secondary)
            }
            ForEach(facts.facts.indices.filter { !facts.facts[$0].isMore }, id: \.self) { index in
                EventFactRow(fact: $facts.facts[index])
            }
            if !more.isEmpty {
                DisclosureGroup {
                    ForEach(more, id: \.self) { index in EventFactRow(fact: $facts.facts[index]) }
                } label: {
                    Text("More Facts ") + Text(more.count.formatted()).foregroundColor(.secondary)
                }
            }
            if showsPreview {
                Divider().padding(.vertical, 4)
                EventFactPreview(predicate: facts.predicate, source: source, model: model, collections: collections,
                                 overlap: overlap)
            }
        }
    }
}


// MARK: - One fact
/// A fact's row: a checkbox with its label and key path, the comparison popup, and the value to compare with. An
/// unticked fact is dimmed and its value can't be typed. A Boolean's value is its own, and "is in" shows the
/// collection's title. The event's type and an exec's standard descriptor have no popup: each shows its value. A
/// ticked fact with no value, or a number's that isn't one, says to type one.
struct EventFactRow: View {
    @Binding var fact: IndicatorFact

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 10) {
                Toggle(isOn: $fact.isTicked) {
                    VStack(alignment: .leading, spacing: 1) {
                        Text(fact.label)
                        Text(fact.keyPath).font(.caption.monospaced()).foregroundStyle(.secondary)
                            .lineLimit(1).truncationMode(.middle)
                    }
                }
                .toggleStyle(.checkbox)
                .disabled(fact.isEventType)
                .frame(maxWidth: .infinity, alignment: .leading)
                if fact.isEventType || fact.fixedClause != nil {
                    Text(fact.text).frame(width: 440, alignment: .leading)
                } else {
                    let held = collectionTitle
                    Picker("Comparison", selection: Binding { fact.comparison } set: { fact.choose($0) }) {
                        ForEach(fact.comparisons, id: \.self) { Text($0.title).tag($0) }
                    }
                    .labelsHidden()
                    .pickerStyle(.menu)
                    // macOS 26 sizes a menu to its longest choice, so the menus line up on their left edges.
                    .frame(width: 170, alignment: .leading)
                    if let held {
                        Text(held).frame(width: 260, alignment: .leading)
                    } else {
                        TextField("Value", text: $fact.text)
                            .labelsHidden()
                            .textFieldStyle(.roundedBorder)
                            .font(.body.monospaced())
                            .frame(width: 260)
                            .disabled(!fact.isTicked || isBoolean)
                    }
                }
            }
            .opacity(fact.isTicked ? 1 : 0.55)
            if let problem = fact.valueProblem {
                Text(problem).font(.caption).foregroundStyle(.orange)
            }
        }
    }

    /// Is its value a Boolean, which it writes itself?
    private var isBoolean: Bool {
        if case .boolean = fact.value { true } else { false }
    }

    /// The collection "is in" compares with, by its title, which shows in place of a value. `nil` for any other
    /// comparison.
    private var collectionTitle: String? {
        if case .inCollection(_, let title) = fact.comparison { title } else { nil }
    }
}


// MARK: - Preview
/// What a predicate written from an event's facts finds among the main window's events, whether it includes that
/// event, and an indicator that already marks what it finds (``IndicatorPreview``).
struct EventFactPreview: View {
    let predicate: String
    let source: NSManagedObjectID?
    let model: EventQueryModel?
    let collections: IndicatorCollections
    /// The indicators that may already mark what it finds, or `nil` for none.
    var overlap: PreviewOverlap?

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            IndicatorPreview(predicate: (try? collections.expanded(predicate)) ?? predicate,
                             isUsable: IndicatorFactSet.problem(of: .event(predicate), with: collections) == nil,
                             model: model, source: source, overlap: overlap)
        }
    }
}
