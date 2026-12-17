//
//  IndicatorEditing.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 11/8/26.
//

import Foundation


// MARK: - An editor's indicator
/// What an indicator editor's window opened: an indicator, and whether it's a new one, decided once as it opens.
/// Saving sends ``IndicatorEngine/change(_:from:completion:)`` its ``original``, so an edit of an indicator another
/// writer removed while the editor was open is refused as an update rather than added back, whatever the set has by
/// then. The editor stays open and says why. It's the value the window shows. Two are equal when they edit the same
/// indicator, so Edit brings forward the window already open on it even after the indicator changed in Settings.
public struct IndicatorEditing: Identifiable, Hashable, Codable {
    /// The indicator to start the editor from.
    public let indicator: Indicator
    /// The indicator as the set had it when the editor opened, or `nil` for a new one.
    public let original: Indicator?
    /// The recorded events Start from an Event opens with as the editor opens, by their ids. None opens nothing.
    public let events: [UUID]
    /// An event already chosen to start it from, by its id, which the preview says whether the rule includes. `nil`
    /// for none.
    public let source: UUID?

    /// The editor's identity: its indicator's.
    public var id: UUID { indicator.id }

    /// Is it a new indicator, which the editor adds and can't delete?
    public var isNew: Bool { original == nil }

    /// - Parameters:
    ///   - indicator: An indicator to add: from Add Indicator, New Indicator or New Indicator from Event.
    ///   - events: The events to start it from, or none.
    ///   - source: The event it was already started from, or `nil`.
    /// - Returns: An editor for it, which adds it.
    public static func new(_ indicator: Indicator, events: [UUID] = [], source: UUID? = nil) -> IndicatorEditing {
        IndicatorEditing(indicator: indicator, original: nil, events: events, source: source)
    }

    /// - Parameter indicator: An indicator the set has: from Edit, a row's click or Show in Settings.
    /// - Returns: An editor for it, which only ever updates it.
    public static func existing(_ indicator: Indicator) -> IndicatorEditing {
        IndicatorEditing(indicator: indicator, original: indicator, events: [], source: nil)
    }

    /// The same editor without its events, which its window keeps once Start from an Event has opened with them, so
    /// a window restored as Mac Monitor opens doesn't open it again. It's equal to this one, so it's the same window.
    ///
    /// - Returns: The editor with no events, its source kept.
    public func withoutEvents() -> IndicatorEditing {
        IndicatorEditing(indicator: indicator, original: original, events: [], source: source)
    }

    /// - Parameters:
    ///   - indicator: The indicator to start the editor from.
    ///   - original: The indicator as the set has it, or `nil` for a new one.
    ///   - events: The events to start it from.
    ///   - source: The event it was already started from, or `nil`.
    private init(indicator: Indicator, original: Indicator?, events: [UUID], source: UUID?) {
        (self.indicator, self.original, self.events, self.source) = (indicator, original, events, source)
    }

    /// Decode what a window opened. One saved before it had events or a source has none.
    ///
    /// - Parameter decoder: The decoder.
    /// - Throws: When its indicator is missing or a key isn't what it should be.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        indicator = try container.decode(Indicator.self, forKey: .indicator)
        original = try container.decodeIfPresent(Indicator.self, forKey: .original)
        events = try container.decodeIfPresent([UUID].self, forKey: .events) ?? []
        source = try container.decodeIfPresent(UUID.self, forKey: .source)
    }

    /// - Returns: Do both edit the same indicator?
    public static func == (lhs: IndicatorEditing, rhs: IndicatorEditing) -> Bool { lhs.id == rhs.id }

    /// - Parameter hasher: Takes the indicator's identity only.
    public func hash(into hasher: inout Hasher) { hasher.combine(id) }
}


// MARK: Closing
public extension IndicatorEditing {
    /// What an editor's window does when its close button, File > Close, Cancel or Escape asks it to close.
    enum CloseAnswer: Equatable, Sendable {
        /// It closes. Nothing is unsaved.
        case close
        /// It asks whether to save the changes first.
        case ask
        /// It stays open and asks nothing. A save waits for the Security Extension's answer, which decides.
        case wait
    }

    /// How an editor's window answers a request to close. While a save waits, the window stays, so the edits the
    /// Security Extension then takes aren't ones the user chose to lose, and a refusal has the editor to show it.
    ///
    /// - Parameters:
    ///   - isEdited: Does the editor have changes unsaved?
    ///   - isSaving: Is a save waiting for the Security Extension's answer?
    /// - Returns: ``CloseAnswer/wait`` while a save waits, else ``CloseAnswer/ask`` with changes unsaved, else
    ///   ``CloseAnswer/close``.
    static func closeAnswer(isEdited: Bool, isSaving: Bool) -> CloseAnswer {
        guard !isSaving else { return .wait }
        return isEdited ? .ask : .close
    }
}
