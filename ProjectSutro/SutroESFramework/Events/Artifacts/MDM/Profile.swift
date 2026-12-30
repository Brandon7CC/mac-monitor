//
//  Profile.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 10/2/25.
//

import Foundation

/// Models a ``es_profile_t``
public struct Profile: Codable, Hashable {
    public var identifier: String
    public var uuid: String
    
    /// ``es_profile_source_t``
    public var install_source: Int16
    public var install_source_string = ""
    
    public var organization: String
    public var display_name: String
    public var scope: String
    
    public func toString() -> String {
        return "[Scope: \(scope)]  Name: \(display_name), ID: \(identifier)"
    }
    
    public var installSourceShortName: String { install_source_string.droppingPrefix("ES_PROFILE_SOURCE_") }
    
    public init(from profile: es_profile_t) {
        self.identifier = profile.identifier.string ?? ""
        self.uuid = profile.uuid.string ?? ""
        self.organization = profile.organization.string ?? ""
        self.display_name = profile.display_name.string ?? ""
        self.scope = profile.scope.string ?? ""
        
        self.install_source = Int16(profile.install_source.rawValue)
        enrich()
    }
}


// MARK: - Mac Monitor enrichment
extension Profile: ESEnrichable {
    /// Derive the install source's name.
    public mutating func enrich() {
        install_source_string = Self.installSourceNames.name(of: Int(install_source))
    }

    /// The names of `es_profile_source_t`'s values.
    static let installSourceNames = ConstantNames([
        ES_PROFILE_SOURCE_MANAGED.rawValue: "ES_PROFILE_SOURCE_MANAGED",
        ES_PROFILE_SOURCE_INSTALL.rawValue: "ES_PROFILE_SOURCE_INSTALL",
    ])
}
