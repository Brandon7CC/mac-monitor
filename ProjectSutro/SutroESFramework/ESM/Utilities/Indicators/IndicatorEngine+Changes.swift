//
//  IndicatorEngine+Changes.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/15/26.
//

import Foundation


// MARK: - Changes
public extension IndicatorEngine {
    /// Add indicators, or replace those with their identities, in their place (``IndicatorRequest/Operation/add``):
    /// a new indicator, a Duplicate, an import, or a 3.0 import offer.
    ///
    /// - Parameters:
    ///   - indicators: The indicators.
    ///   - completion: Called with the reply, or `nil`.
    func add(_ indicators: [Indicator], completion: ((IndicatorReply?) -> Void)? = nil) {
        send(IndicatorRequest(.add, indicators: indicators), completion: completion)
    }

    /// Change some fields of indicators the set has (``IndicatorRequest/Operation/update``): an edit.
    ///
    /// - Parameters:
    ///   - indicators: The indicators, edited.
    ///   - fields: The fields to take from them.
    ///   - completion: Called with the reply, or `nil`.
    func update(_ indicators: [Indicator], fields: [Indicator.EditableField],
                completion: ((IndicatorReply?) -> Void)? = nil) {
        send(IndicatorRequest(.update, indicators: indicators, fields: fields), completion: completion)
    }

    /// Make the Mac's set have an indicator as Settings' editor or a row left it. A new one is added. Otherwise only
    /// what changed from the copy the editor opened with is sent: its switch, then the editable fields that differ.
    /// So another writer's change to anything else, such as `macmonitor` turning it off while the editor was open,
    /// stays, and one removed meanwhile is refused rather than brought back.
    ///
    /// The switch goes first, and the fields only once it's taken. When the fields are refused, the switch is put
    /// back, so a refused change leaves the Mac's indicator as it was.
    ///
    /// - Parameters:
    ///   - edited: The indicator as edited. Its view switches are the user's (``IndicatorOverlay``), never sent.
    ///   - original: The indicator as the editor opened it, or `nil` for a new one.
    ///   - completion: Called once the Mac's set has it, with `nil`, or with why it doesn't, which is also
    ///     ``failure``. Called at once when nothing the Mac keeps changed.
    func change(_ edited: Indicator, from original: Indicator?, completion: @escaping (String?) -> Void = { _ in }) {
        let refusal: (IndicatorReply?) -> String? = { [weak self] reply in
            reply?.status == .ok ? nil : self?.failure ?? Self.updateNotice
        }
        guard let original else { return add([edited]) { completion(refusal($0)) } }
        let fields = original.changedFields(to: edited)
        let sendFields = { [weak self] (finished: @escaping (String?) -> Void) in
            guard !fields.isEmpty else { return finished(nil) }
            self?.update([edited], fields: fields) { finished(refusal($0)) }
        }
        guard edited.isEnabled != original.isEnabled else { return sendFields(completion) }
        setEnabled([edited.id], edited.isEnabled) { [weak self] reply in
            if let reason = refusal(reply) { return completion(reason) }
            sendFields { reason in
                guard let reason else { return completion(nil) }
                /// The switch goes back. The refusal stays the failure, whatever the reply to that says.
                self?.setEnabled([edited.id], original.isEnabled) { _ in
                    self?.failure = reason
                    completion(reason)
                }
            }
        }
    }

    /// - Parameters:
    ///   - ids: The indicators to remove.
    ///   - completion: Called with the reply, or `nil`.
    func remove(_ ids: [UUID], completion: ((IndicatorReply?) -> Void)? = nil) {
        send(IndicatorRequest(.remove, ids: ids), completion: completion)
    }

    /// - Parameters:
    ///   - ids: The indicators to turn on or off.
    ///   - enabled: On or off.
    ///   - completion: Called with the reply, or `nil`.
    func setEnabled(_ ids: [UUID], _ enabled: Bool, completion: ((IndicatorReply?) -> Void)? = nil) {
        send(IndicatorRequest(.setEnabled, ids: ids, enabled: enabled), completion: completion)
    }

    /// Make the set the indicators the Security Extension ships again (``IndicatorRequest/Operation/reset``): its
    /// own list, not this app's, which differs when the two are different builds.
    ///
    /// - Parameter completion: Called with the reply, or `nil`.
    func restoreDefaults(completion: ((IndicatorReply?) -> Void)? = nil) {
        send(IndicatorRequest(.reset), completion: completion)
    }
}
