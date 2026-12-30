//
//  PredicateEditorMode.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - Editor mode
/// Whether a predicate field shows the builder or the text, and what keeps the two in step. The builder is offered
/// only for a predicate it shows exactly (``PredicateBuilder/read(_:)``), and for a new predicate, which it shows as
/// one blank row. The text is rewritten only after an edit in the builder, and an edit that puts the predicate back
/// as it was loaded puts its text back byte for byte. A change to the text from anywhere else is read again.
///
/// The builder shows a predicate's event apart from its rows (``PredicateEvent``), as the Event menu above them. The
/// rows are ``loaded``, and the text is written from the event and the rows together.
public struct PredicateEditorMode: Equatable {
    /// What the field shows.
    public enum Mode: Hashable, Sendable {
        case builder, text
    }

    /// What the Event menu says.
    public enum EventChoice: Hashable, Sendable {
        /// Nothing is picked yet, as in a new predicate, whose rows can't be added to.
        case unchosen
        /// One event, by its key under `event`, as `exec`.
        case event(String)
        /// Any event.
        case any

        /// The event's key, or `nil` for none picked or any event.
        public var event: String? {
            if case .event(let key) = self { key } else { nil }
        }
    }

    /// A change of event that clears rows, which waits for an answer.
    public struct PendingEvent: Equatable {
        /// What the Event menu is to say once it's confirmed.
        public let choice: EventChoice
        /// The rows it leaves, and how many it clears.
        public let change: PredicateEvent.Change
    }

    /// What picking an event in the Event menu asks of the field.
    public enum Request: Equatable {
        /// Nothing: the menu already says that.
        case unchanged
        /// Write this text. The event is changed and the rows are loaded again.
        case write(String)
        /// Ask first, since the change clears rows. ``confirm(_:)`` makes it, and ``cancel()`` leaves the menu as it
        /// was.
        case confirm(PendingEvent)
    }

    /// What the field shows now.
    public private(set) var mode: Mode
    /// Why the builder can't show the text now, or `nil` when it can.
    public private(set) var refusal: PredicateBuilder.Refusal?
    /// What the Event menu says.
    public private(set) var eventChoice = EventChoice.unchosen
    /// The event the Event menu has picked, or `nil` for none or any event.
    public var event: String? { eventChoice.event }
    /// Can the rows be added to? The text always can. The builder can once an event or any event is picked.
    public var rowsAreOpen: Bool { mode == .text || eventChoice != .unchosen }
    /// The change of event that waits for an answer, or `nil`.
    public private(set) var pending: PendingEvent?
    /// The rows the builder shows after its next load, or `nil` for one blank row. A predicate's event isn't among
    /// them, which the menu shows.
    public private(set) var loaded: NSPredicate?
    /// Goes up each time the builder must load ``loaded`` again.
    public private(set) var generation = 0
    /// The text ``loaded`` was read from.
    private var loadedText = ""
    /// The whole predicate ``loadedText`` parses to, its event and rows together.
    private var loadedWhole: NSPredicate?
    /// The predicate the text says now, its event and rows together, as the builder last read or wrote it.
    private var shown: NSPredicate?
    /// The text the builder last wrote, which isn't read again when it comes back.
    private var written: String?
    /// Is an empty text still a new predicate? It is until it's been typed into.
    private var isNew: Bool

    /// - Parameter text: The predicate's text as the field opens. Builder when it shows it, or it's new.
    public init(text: String) {
        isNew = text.isEmpty
        mode = .text
        load(text)
    }

    /// - Parameter text: A predicate's text.
    /// - Returns: Why the builder can't show it, or `nil` when it can. An empty predicate is shown only while
    ///   it's new, or after the builder wrote it.
    public func refusal(for text: String) -> PredicateBuilder.Refusal? {
        if text.isEmpty, isNew || written == "" { return nil }
        guard case .failure(let refusal) = PredicateBuilder.read(text) else { return nil }
        return refusal
    }

    /// Show the builder or the text. The builder reads the text again first, and isn't shown for a text it refuses.
    ///
    /// - Parameters:
    ///   - mode: What to show.
    ///   - text: The predicate's text now.
    public mutating func select(_ mode: Mode, text: String) {
        guard mode != self.mode else { return }
        if mode == .builder {
            load(text)
        } else {
            self.mode = .text
            refusal = refusal(for: text)
        }
    }

    /// The text changed. A text the builder wrote is already shown. Any other is read again: the builder loads it,
    /// or gives way to the text with the reason it can't show it.
    ///
    /// - Parameter text: The predicate's text now.
    public mutating func textChanged(_ text: String) {
        guard text != written else { return }
        written = nil
        isNew = isNew && text.isEmpty
        if mode == .builder {
            load(text)
        } else {
            refusal = refusal(for: text)
        }
    }

    /// The builder couldn't show the predicate exactly, so the field shows the text.
    public mutating func failed() {
        mode = .text
        refusal = PredicateBuilder.Refusal("The builder can't show this predicate exactly.")
    }

    /// The predicate in the builder was edited.
    ///
    /// - Parameter predicate: The editor's predicate, which is the rows without the event, or `nil` with no rows.
    /// - Returns: The text to write: the text it was loaded from when it's that predicate again, else the text
    ///   ``PredicateBuilder/text(of:)`` writes for the event and the rows. `nil` when the predicate the text says is
    ///   unchanged.
    public mutating func edited(_ predicate: NSPredicate?) -> String? {
        let whole = PredicateEvent.joined(event, predicate.flatMap(PredicateBuilder.filled))
        return whole == shown ? nil : write(whole)
    }

    /// Ask for what the Event menu says. Rows that name the old event's keys take the new event's when it has them
    /// (``PredicateEvent/rewriting(_:from:to:)``). A change that would clear rows waits for an answer instead.
    ///
    /// - Parameters:
    ///   - choice: The event, any event, or none.
    ///   - rows: The rows the builder holds now, or `nil` for none. Under any event the old event is the one they
    ///     name.
    /// - Returns: What the field is to do.
    public mutating func requestEvent(_ choice: EventChoice, rows: NSPredicate?) -> Request {
        guard choice != eventChoice else { return .unchanged }
        let old = event ?? (eventChoice == .any ? KeyPathChoices.event(in: rows) : nil)
        let change = PredicateEvent.rewriting(rows, from: old, to: choice.event)
        guard change.cleared > 0 else { return .write(choose(choice, rows: change.rows)) }
        let ask = PendingEvent(choice: choice, change: change)
        pending = ask
        return .confirm(ask)
    }

    /// Make a change of event that was asked about, clearing its rows.
    ///
    /// - Parameter pending: The change ``requestEvent(_:rows:)`` returned.
    /// - Returns: The text to write.
    public mutating func confirm(_ pending: PendingEvent) -> String {
        choose(pending.choice, rows: pending.change.rows)
    }

    /// Leave the Event menu as it was, as the answer to a change of event that asked first.
    public mutating func cancel() {
        pending = nil
    }

    /// Pick what the Event menu says. The builder loads the rows again, and the text is written for the new event.
    ///
    /// - Parameters:
    ///   - choice: The event, any event, or none.
    ///   - rows: The rows as they're to be shown, which ``PredicateEvent/rewriting(_:from:to:)`` gives for a new
    ///     event, or `nil` for one blank row.
    /// - Returns: The text to write, which is the text it was loaded from when the event and the rows are as they
    ///   were then.
    public mutating func choose(_ choice: EventChoice, rows: NSPredicate?) -> String {
        eventChoice = choice
        pending = nil
        loaded = rows.flatMap(PredicateBuilder.filled)
        generation += 1
        isNew = false
        return write(PredicateEvent.joined(event, loaded))
    }

    /// Say a whole predicate is the one shown.
    ///
    /// - Parameter whole: The event and the rows together, with every row filled in.
    /// - Returns: The text that writes it: the text it was loaded from when it's that predicate, else
    ///   ``PredicateBuilder/text(of:)``.
    private mutating func write(_ whole: NSPredicate?) -> String {
        shown = whole
        let text = whole != nil && whole == loadedWhole ? loadedText : PredicateBuilder.text(of: whole)
        written = text
        return text
    }

    /// Read a text into the builder, or show the text with the reason the builder can't.
    ///
    /// - Parameter text: The predicate's text.
    private mutating func load(_ text: String) {
        if let refusal = refusal(for: text) {
            (mode, self.refusal) = (.text, refusal)
            return
        }
        let predicate = text.isEmpty ? nil : try? PredicateBuilder.read(text).get()
        let split = PredicateEvent.split(predicate)
        let previous = eventChoice
        eventChoice = split.event.map(EventChoice.event) ?? (predicate != nil || previous == .any ? .any : .unchosen)
        (mode, refusal, loaded, pending) = (.builder, nil, split.rows, nil)
        (shown, loadedText, loadedWhole) = (predicate, text, predicate)
        generation += 1
    }
}
