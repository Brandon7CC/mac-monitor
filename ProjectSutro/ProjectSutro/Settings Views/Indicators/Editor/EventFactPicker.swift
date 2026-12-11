//
//  EventFactPicker.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/11/26.
//

import SwiftUI
import CoreData
import SutroESFramework


// MARK: - Choice
/// What Start from an Event hands the editor: a predicate for one event, or a sequence for several, with the event it
/// was started from and the indicator a new one may take its look from.
enum EventFactChoice {
    case predicate(String, source: NSManagedObjectID, look: Indicator?)
    case sequence(IndicatorSequence, source: NSManagedObjectID, look: Indicator?)

    /// The event it was started from: the one event, or a sequence's last.
    var source: NSManagedObjectID {
        switch self {
        case .predicate(_, let source, _), .sequence(_, let source, _): source
        }
    }

    /// The indicator a new one takes its look from, or `nil` for none.
    var look: Indicator? {
        switch self {
        case .predicate(_, _, let look), .sequence(_, _, let look): look
        }
    }

    /// How many events it was started from.
    var events: Int {
        switch self {
        case .predicate: 1
        case .sequence(let sequence, _, _): sequence.steps.count
        }
    }
}


// MARK: - Picker
/// The recorded events, newest first, to start an indicator from, with a search field and a type popup. One event
/// selected shows its facts to tick (``EventFactRows``). Two to eight show a step each, with what ties them
/// (``SequenceFactSteps``). Past eight, the oldest selected is let go. A step's facts as ticked are kept for its event
/// when the selection changes. It only writes ``choice``: a predicate or a sequence, recomputed on every change, or
/// `nil` while a ticked fact needs a value, nothing ties the steps, or what they write can't be used.
struct EventFactPicker: View {
    /// The events to select as it opens, by their ids.
    let start: [UUID]
    /// The main window's queries, for the preview, or `nil` with no main window.
    let model: EventQueryModel?
    /// The Mac's collections.
    let collections: IndicatorCollections
    /// The indicators that may already mark what one event's facts find, or `nil` for none.
    let overlap: PreviewOverlap?
    @Binding var choice: EventFactChoice?

    @State private var events: [RepresentativeEvent]?
    @State private var query = ""
    /// The type the popup shows, or "" for All Types.
    @State private var type = ""
    @State private var selection = Set<NSManagedObjectID>()
    /// The selected events, oldest selected first.
    @State private var order: [NSManagedObjectID] = []
    /// Each selected event, read once, with its facts as ticked.
    @State private var picked: [NSManagedObjectID: PickedEvent] = [:]
    /// The selected events as a sequence, while two or more are selected.
    @State private var sequence: IndicatorFactSequence?
    /// The collections each fact's value is in, checked once while the sheet is open.
    @State private var factCollections: IndicatorFactCollections?

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if events?.isEmpty == true {
                VStack(spacing: 6) {
                    Text("No events are recorded").font(.headline)
                    Text("Record some events or open a trace, then choose one to start from.")
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                list
                ScrollView {
                    details.frame(maxWidth: .infinity, alignment: .leading).padding(.vertical, 4)
                }
            }
        }
        .task {
            let listed = await RepresentativeEvent.recent(including: start)
            events = listed
            selection = Set(listed.filter { start.contains($0.uuid) }.prefix(IndicatorSequence.Limits.steps.upperBound)
                .map(\.id))
        }
        .onChange(of: selection, perform: reselect)
    }

    /// The search field, the type popup, and the events.
    @ViewBuilder
    private var list: some View {
        let types = Set((events ?? []).map(\.type)).sorted()
        let shown = (events ?? []).filter { event in
            (type.isEmpty || event.type == type) && (query.isEmpty || [event.type, event.process, event.context]
                .contains { $0.localizedCaseInsensitiveContains(query) })
        }
        HStack {
            TextField("Search", text: $query, prompt: Text("Search events")).textFieldStyle(.roundedBorder)
            Picker("Type", selection: $type) {
                Text("All Types").tag("")
                Divider()
                ForEach(types, id: \.self) { Text(EventNames.chartLabel($0)).tag($0) }
            }
            .labelsHidden()
            .fixedSize()
        }
        Table(shown, selection: $selection) {
            TableColumn("Time", value: \.time).width(min: 70, ideal: 90)
            TableColumn("Type") { Text(EventNames.chartLabel($0.type)) }.width(min: 80, ideal: 130)
            TableColumn("Process") { Text($0.process).truncationMode(.middle).help($0.process) }
            TableColumn("Context") { Text($0.context).truncationMode(.middle).help($0.context) }
        }
        .frame(height: 180)
        .overlay { if events == nil { ProgressView() } }
    }

    /// The selected event's facts, the sequence's steps, or what to do.
    @ViewBuilder
    private var details: some View {
        if order.count > 1, let sequence {
            SequenceFactSteps(sequence: Binding(get: { sequence }, set: edited),
                              source: order.compactMap { picked[$0] }.max { $0.time < $1.time }?.id, model: model,
                              collections: collections)
        } else if let id = order.first, let event = picked[id] {
            VStack(alignment: .leading, spacing: 2) {
                Text(event.facts.title).font(.headline)
                Text("\(event.facts.typeLabel) · \(events?.first { $0.id == id }?.time ?? "")")
                    .font(.caption).foregroundStyle(.secondary)
            }
            .padding(.bottom, 4)
            EventFactRows(facts: Binding { event.facts } set: { picked[id]?.facts = $0; updateChoice() },
                          source: id, model: model, collections: collections, overlap: overlap)
        } else {
            Text("Pick an event to keep its facts.").foregroundStyle(.secondary)
        }
    }

    /// Follow a new selection: keep the order events were selected in, let the oldest go past eight, read each new
    /// event, and make the sequence again.
    ///
    /// - Parameter selected: The table's selection.
    private func reselect(_ selected: Set<NSManagedObjectID>) {
        order = order.filter(selected.contains) + selected.filter { !order.contains($0) }
        let most = IndicatorSequence.Limits.steps.upperBound
        if order.count > most { order.removeFirst(order.count - most) }
        let known = factCollections ?? IndicatorFactCollections(collections)
        factCollections = known
        for id in order where picked[id] == nil {
            picked[id] = PickedEvent.picked(id, collections: known)
        }
        order = order.filter { picked[$0] != nil }
        if Set(order) != selected { selection = Set(order) }
        sequence = order.count > 1
            ? IndicatorFactSequence(events: order.compactMap { picked[$0] }.map { ($0.facts, $0.record, $0.time) })
            : nil
        updateChoice()
    }

    /// Take the steps as edited, and keep each step's facts for its event.
    ///
    /// - Parameter edited: The sequence as its steps left it.
    private func edited(_ edited: IndicatorFactSequence) {
        sequence = edited
        for step in edited.steps where order.indices.contains(step.event) {
            picked[order[step.event]]?.facts = step.facts
        }
        updateChoice()
    }

    /// Write the choice as the facts stand.
    private func updateChoice() {
        let events = order.compactMap { picked[$0] }
        if events.count > 1, let sequence, !sequence.steps.contains(where: \.facts.needsValue),
           sequence.problem(with: collections) == nil, let last = events.max(by: { $0.time < $1.time }) {
            choice = .sequence(sequence.sequence, source: last.id, look: last.look)
        } else if events.count == 1, let event = events.first, !event.facts.needsValue,
                  event.facts.problem(with: collections) == nil {
            choice = .predicate(event.facts.predicate, source: event.id, look: event.look)
        } else {
            choice = nil
        }
    }
}
