//
//  IndicatorCollection.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - Collections
/// A named set of values an indicator's predicate compares a field with, as `target_path IN $launch_folders`. Each
/// entry says how it matches, as the indicators repository's collections do, and every use is expanded into
/// comparisons before anything parses the predicate (``IndicatorCollections/expanded(_:)``). A Mac's collections are
/// saved with its indicators:
///
/// ```json
/// { "name": "launch_folders", "description": "Folders launchd reads jobs from.", "holds": "paths",
///   "caseInsensitive": false, "entries": [ { "kind": "subpath", "value": "/Library/LaunchAgents" } ] }
/// ```
public struct IndicatorCollection: Codable, Hashable, Sendable {
    /// What its values are, for grouping collections and picking their symbol, as the indicators repository's
    /// folders group them. It doesn't change how they match.
    public enum Holds: String, Codable, CaseIterable, Sendable {
        case paths, processes, fileTypes, commandLines, hosts, other
    }

    /// One value and how it matches.
    public struct Entry: Codable, Hashable, Sendable {
        /// How an entry's value matches, as the indicators repository names each kind.
        public enum Kind: String, Codable, CaseIterable, Sendable {
            /// That exact value. A collection's literals join into one `IN` set.
            case literal
            /// The folder and everything in it.
            case subpath
            /// Values that start with it.
            case prefix
            /// Values that end with it.
            case suffix
            /// Values that have it anywhere in them.
            case contains
            /// Values that match the pattern, where `*` is any run of characters, a `/` included.
            case like
            /// That path, relative to a home folder, in root's home and in each user's folder in `/Users`. It matches
            /// `/Users/a/.zshrc` for `.zshrc`, but not `/Users/a/src/.zshrc`.
            case home
            /// That folder, relative to a home folder, and everything in it, matched as ``home`` is.
            case homeSubpath = "home_subpath"
            /// Paths that start with it, relative to a home folder, matched as ``home`` is.
            case homePrefix = "home_prefix"
        }

        /// What tells two entries apart: the kind and the value's UTF-8 bytes. `String`'s `==`, which this type's
        /// is made of, takes canonically equal spellings, such as "Café" composed and decomposed, as one, where the
        /// Security Extension compares bytes and the indicators repository compares code points.
        struct Identity: Hashable {
            let kind: Kind
            let bytes: [UInt8]
        }

        /// How it matches.
        public var kind: Kind
        /// What it matches, always a string.
        public var value: String

        /// Its kind and its value's bytes, which a collection lists once each.
        var identity: Identity { Identity(kind: kind, bytes: Array(value.utf8)) }

        /// - Parameters:
        ///   - kind: How it matches.
        ///   - value: What it matches.
        public init(_ kind: Kind, _ value: String) {
            (self.kind, self.value) = (kind, value)
        }

        /// Its keys as it's saved. Each name is only here, so renaming one changes nothing else.
        private enum CodingKeys: String, CodingKey {
            case kind, value
        }

        /// Decode an entry: its kind and value, and nothing else.
        ///
        /// - Parameter decoder: The decoder.
        /// - Throws: When a key is missing or isn't what it should be, or it has a key this build doesn't know, which
        ///   a newer build's entry may use to match otherwise.
        public init(from decoder: Decoder) throws {
            try decoder.refuseKeys(outside: CodingKeys.self)
            let container = try decoder.container(keyedBy: CodingKeys.self)
            (kind, value) = (try container.decode(Kind.self, forKey: .kind),
                             try container.decode(String.self, forKey: .value))
        }
    }

    /// What a predicate calls it after `$`: a lowercase letter, then lowercase letters, digits and underscores.
    public var name: String
    /// What it holds and why, for people reading it.
    public var description: String
    /// What its values are.
    public var holds: Holds
    /// Does every entry ignore case? Each comparison then takes `[c]`.
    public var caseInsensitive: Bool
    /// Its values, in order. A use expands them in this order, its literals together where the first one is.
    public var entries: [Entry]

    /// - Parameters:
    ///   - name: What a predicate calls it.
    ///   - description: What it holds and why.
    ///   - holds: What its values are.
    ///   - caseInsensitive: Does every entry ignore case?
    ///   - entries: Its values.
    public init(name: String, description: String = "", holds: Holds = .other, caseInsensitive: Bool = false,
                entries: [Entry]) {
        (self.name, self.description, self.holds) = (name, description, holds)
        (self.caseInsensitive, self.entries) = (caseInsensitive, entries)
    }

    /// Its keys as it's saved and exchanged. Each name is only here, so renaming one changes nothing else.
    private enum CodingKeys: String, CodingKey {
        case name, description, holds, caseInsensitive, entries
    }

    /// Decode a collection. One without a description has an empty one, one without `holds` holds other values, one
    /// without `caseInsensitive` minds case, and one without entries has none, which its checks refuse. Every key is
    /// always written.
    ///
    /// - Parameter decoder: The decoder.
    /// - Throws: When its name is missing, or a key isn't what it should be, such as an entry kind or a `holds` this
    ///   build doesn't know, or a value that isn't a string. A key this build doesn't know, on it or on an entry,
    ///   refuses it too: a newer build's key may change what it matches, so it's kept as saved rather than read
    ///   without the key and written back without it.
    public init(from decoder: Decoder) throws {
        try decoder.refuseKeys(outside: CodingKeys.self)
        let container = try decoder.container(keyedBy: CodingKeys.self)
        name = try container.decode(String.self, forKey: .name)
        description = try container.decodeIfPresent(String.self, forKey: .description) ?? ""
        holds = try container.decodeIfPresent(Holds.self, forKey: .holds) ?? .other
        caseInsensitive = try container.decodeIfPresent(Bool.self, forKey: .caseInsensitive) ?? false
        entries = try container.decodeIfPresent([Entry].self, forKey: .entries) ?? []
    }
}


// MARK: - Keys a build doesn't know
/// Any key of a JSON object.
private struct AnyKey: CodingKey {
    let stringValue: String
    var intValue: Int? { nil }

    /// - Parameter stringValue: The key.
    init(stringValue: String) {
        self.stringValue = stringValue
    }

    /// - Parameter intValue: An index, which an object's key never is.
    init?(intValue: Int) {
        nil
    }
}


private extension Decoder {
    /// Refuse an object with a key outside a type's own.
    ///
    /// - Parameter keys: The type's keys.
    /// - Throws: `DecodingError.dataCorrupted` naming the first key it doesn't know, in name order, or the error
    ///   reading it as an object.
    func refuseKeys<Keys: CodingKey>(outside keys: Keys.Type) throws {
        let container = try container(keyedBy: AnyKey.self)
        let unknown = container.allKeys.map(\.stringValue).filter { Keys(stringValue: $0) == nil }.sorted()
        guard let first = unknown.first else { return }
        throw DecodingError.dataCorrupted(.init(codingPath: codingPath,
                                                debugDescription: "It has a key this build doesn't know, “\(first)”."))
    }
}
