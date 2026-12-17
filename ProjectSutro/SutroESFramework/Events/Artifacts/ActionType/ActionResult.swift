//
//  ActionResult.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 4/14/25.
//

import Foundation


/// Models an `action_type` union from an `es_message_t`
public struct ActionResult: Codable, Hashable {
    public var result_type: Int?
    public var result_type_human: String?
    public var result: AuthResult?
    
    init(from message: es_message_t) {
        
        /// Switch on the action type
        switch message.action_type {
        /// The result is an auth result
        case ES_ACTION_TYPE_AUTH:
            /// `es_event_id_t` only contains a reserved field
            /// An opaque identifier for events.
            break
        /// The result is a flags result
        case ES_ACTION_TYPE_NOTIFY:
            self.result_type = Int(message.action.notify.result_type.rawValue)
            
            /// Switch on the result type: `es_result_type_t`
            switch message.action.notify.result_type {
            case ES_RESULT_TYPE_AUTH:
                self.result = AuthResult(from: message.action.notify.result.auth)
            case ES_RESULT_TYPE_FLAGS:
                self.result = AuthResult(from: message.action.notify.result.flags)
            default:
                break
            }
            enrich()
        default:
            break
        }
    }
}


// MARK: - Mac Monitor enrichment
extension ActionResult: ESEnrichable {
    /// Derive the result type's name.
    public mutating func enrich() {
        if let name = result_type.flatMap({ Self.resultTypeNames.names[$0] }) { result_type_human = name }
    }

    /// The names of `es_result_type_t`'s values. Any other value has no name.
    static let resultTypeNames = ConstantNames([
        ES_RESULT_TYPE_AUTH.rawValue: "ES_RESULT_TYPE_AUTH", ES_RESULT_TYPE_FLAGS.rawValue: "ES_RESULT_TYPE_FLAGS",
    ])
}


public struct ActionResultWrapper: Codable, Hashable {
    public var result: ActionResult?
    
    init(from message: es_message_t) {
        self.result = ActionResult(from: message)
    }

    /// No result, as a Mac Monitor event has: no Endpoint Security message took an action.
    init() {}
}
