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
public struct PredicateEditorMode: Equatable {
    /// What the field shows.
    public enum Mode: Hashable, Sendable {
        case builder, text
    }

    /// What the field shows now.
    public private(set) var mode: Mode
    /// Why the builder can't show the text now, or `nil` when it can.
    public private(set) var refusal: PredicateBuilder.Refusal?
    /// The predicate the builder shows after its next load, or `nil` for one blank row.
    public private(set) var loaded: NSPredicate?
    /// Goes up each time the builder must load ``loaded`` again.
    public private(set) var generation = 0
    /// The text ``loaded`` was read from.
    private var loadedText = ""
    /// The predicate the text says now, as the builder last read or wrote it.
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
    /// - Parameter predicate: The editor's predicate, or `nil` with no rows.
    /// - Returns: The text to write: the text it was loaded from when it's that predicate again, else the text
    ///   ``PredicateBuilder/text(of:)`` writes. `nil` when the predicate the text says is unchanged.
    public mutating func edited(_ predicate: NSPredicate?) -> String? {
        let filled = predicate.flatMap(PredicateBuilder.filled)
        guard filled != shown else { return nil }
        shown = filled
        let text = filled != nil && filled == loaded ? loadedText : PredicateBuilder.text(of: filled)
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
        (mode, refusal, loaded, shown, loadedText) = (.builder, nil, predicate, predicate, text)
        generation += 1
    }
}
