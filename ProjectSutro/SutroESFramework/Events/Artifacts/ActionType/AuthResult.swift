//
//  AuthResult.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 4/14/25.
//

import Foundation

/// Models an `es_auth_result_t`
public struct AuthResult: Codable, Hashable {
    public var auth: Int?
    public var auth_human: String?
    public var flags: Int64?
    
    // When the action result type is `AUTH`
    init(from authResult: es_auth_result_t) {
        self.auth = Int(authResult.rawValue)
        enrich()
    }
    
    // When the action result type is `FLAGS`
    init(from flags: UInt32) {
        self.flags = Int64(flags)
    }
}


// MARK: - Mac Monitor enrichment
extension AuthResult: ESEnrichable {
    /// Derive the auth result's name.
    public mutating func enrich() {
        guard let auth else { return }
        auth_human = Self.authNames.name(of: auth)
    }

    /// The names of `es_auth_result_t`'s values.
    static let authNames = ConstantNames([
        ES_AUTH_RESULT_ALLOW.rawValue: "ES_AUTH_RESULT_ALLOW", ES_AUTH_RESULT_DENY.rawValue: "ES_AUTH_RESULT_DENY",
    ], unknown: "UNKNOWN_RESULT")
}
