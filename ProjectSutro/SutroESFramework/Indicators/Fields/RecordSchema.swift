//
//  RecordSchema.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 11/25/26.
//

import Foundation


// MARK: - The schema's key paths
/// Every key path of the telemetry schema this build bundles (``TelemetrySchema``), with what its value is: the key
/// paths a rule can compare, and why the others can't be. Each array outside an array of objects has its size too,
/// as `event.exec.args.@count`, a number.
///
/// An array of objects, such as `event.exec.fds`, is a collection a `SUBQUERY` goes through. Its objects' keys
/// (``elements``) are compared one object at a time there, as `$fd.fd` is.
enum RecordSchema {
    /// The aggregate a key path ends with to read an array's size.
    static let count = "@count"

    /// What a key path is.
    enum Lookup: Equatable {
        /// A value a rule compares.
        case kind(IndicatorField.Kind)
        /// A key path of the record whose value a rule can't compare on its own, and why.
        case unsupported(String)
        /// Not a key path of the record.
        case absent
    }

    /// Every key path the schema has, read from the bundled schema once.
    static var paths: [String: Lookup] { read.paths }
    /// The key paths of the keys of an array of objects' objects, outside another array, each with what its value is
    /// as a `SUBQUERY` compares it: `event.exec.fds.fd`.
    static var elements: [String: Lookup] { read.elements }
    /// The arrays of objects outside another array: what a `SUBQUERY` goes through.
    static var collections: Set<String> { read.collections }

    /// The bundled schema, read once.
    private static let read: Reader = reading(nil: false)

    /// The key paths that can be `nil`, read on the first ``canBeNil(_:event:)``. Only the builder in Mac Monitor asks,
    /// so the Security Extension, which reads the schema for its key paths, never builds the set.
    private static let nilable: Set<String> = reading(nil: true).nilable

    /// - Parameter tracksNil: Does the walk keep the key paths that can be `nil`?
    /// - Returns: The bundled schema, walked.
    private static func reading(nil tracksNil: Bool) -> Reader {
        guard let data = try? TelemetrySchema.data(),
              let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            return Reader(definitions: [:], tracksNil: tracksNil)
        }
        var reader = Reader(definitions: root["$defs"] as? [String: Any] ?? [:], tracksNil: tracksNil)
        reader.walk(root, path: [], arrays: 0, through: [], nilable: false)
        reader.keepObjectArrays()
        return reader
    }

    /// - Parameter path: A key path, as in `event.exec.args`.
    /// - Returns: What it is.
    static func lookup(_ path: String) -> Lookup {
        guard let lookup = paths[path] else { return .absent }
        if Self.path(path, isUnder: evaluatedOnly) {
            return .unsupported("the Security Extension writes it once it has evaluated the event's indicators")
        }
        if case .kind = lookup, Self.path(path, isUnder: storedOnly) {
            return .unsupported("Mac Monitor writes it as it stores the event, "
                                + "after the Security Extension evaluates it")
        }
        return lookup
    }

    /// Can a key path be `nil` in a record: left out of it, or null in it? One is when the schema doesn't require it
    /// or lets it be null, or when an object above it is. An event's payload is present when it's the event the
    /// predicate is about, so that event's keys are `nil` only by the schema's own words. Any other event's keys are
    /// left out of the record. An array's size is never offered a check for `nil`, by decision: it's compared as a
    /// number, and a rule reads it only through `.@count`.
    ///
    /// - Parameters:
    ///   - path: A key path, as in `event.exec.command_line`.
    ///   - event: The event the predicate is about, as `exec`, or `nil` for any event.
    /// - Returns: Can it be `nil`? A key path the schema doesn't have can.
    static func canBeNil(_ path: String, event: String?) -> Bool {
        if path.hasSuffix("." + count) { return false }
        guard paths[path] != nil else { return true }
        if nilable.contains(path) { return true }
        let keys = path.split(separator: ".", maxSplits: 2)
        return keys.count > 1 && keys[0] == "event" && String(keys[1]) != event
    }

    /// - Parameter path: The key path of an array of objects' key, as in `event.exec.fds.fd`.
    /// - Returns: What the key's value is, as a `SUBQUERY` compares it one object at a time.
    static func elementLookup(_ path: String) -> Lookup {
        guard let lookup = elements[path] else { return .absent }
        if Self.path(path, isUnder: evaluatedOnly) {
            return .unsupported("the Security Extension writes it once it has evaluated the event's indicators")
        }
        return lookup
    }

    /// The key paths the record has and the Security Extension's event doesn't, or has otherwise: what Mac Monitor
    /// writes as it stores or exports an event (`RecordFieldParityTests`).
    static let storedOnly = ["seq_num", "global_seq_num", "telemetry_version", "event.gatekeeper_user_override.file",
                             "event.gatekeeper_user_override.file_path", "event.gatekeeper_user_override.sha256"]
    /// The indicators a record lists, which the Security Extension writes once it has evaluated the event, the
    /// undetermined ones too.
    static let evaluatedOnly = ["indicators", "indicators_undetermined"]

    /// - Parameters:
    ///   - path: A key path.
    ///   - prefixes: Key paths.
    /// - Returns: Is it one of them, or under one?
    private static func path(_ path: String, isUnder prefixes: [String]) -> Bool {
        prefixes.contains { path == $0 || path.hasPrefix($0 + ".") }
    }

    /// - Parameter path: A key path, as in `event.exec.fds.pipe.pipe_id`.
    /// - Returns: The array of objects it's inside, as `event.exec.fds`, or `nil` when it isn't inside one.
    static func collection(containing path: String) -> String? {
        collections.first { path.hasPrefix($0 + ".") }
    }

    /// The `SUBQUERY` that compares a key path inside an array of objects, for one compared on its own: its
    /// collection, and its key, or for an object, the first key below it that a `SUBQUERY` compares.
    ///
    /// - Parameter path: A key path ``lookup(_:)`` refuses, as in `event.exec.fds.type`.
    /// - Returns: ``SensorProblem/insideList(_:collection:key:)``, or `nil` when it isn't inside an array of
    ///   objects, or nothing at or below it is compared there.
    static func listProblem(_ path: String) -> SensorProblem? {
        guard let collection = collection(containing: path) else { return nil }
        let isCompared = { (key: String) in
            if case .kind = elementLookup(key) { true } else { false }
        }
        guard let key = isCompared(path) ? path : elements.keys.filter({ $0.hasPrefix(path + ".") && isCompared($0) })
            .min() else { return nil }
        return .insideList(path, collection: collection, key: String(key.dropFirst(collection.count + 1)))
    }

    /// Why a key path that ends with an aggregate, and that the record doesn't have, isn't one a rule compares: an
    /// aggregate other than `@count`, or the `@count` of what isn't an array of the record.
    ///
    /// - Parameter path: A key path ``lookup(_:)`` found absent, as in `event.close.yara_scan.@count`.
    /// - Returns: The problem, or `nil` for a key path that doesn't end with an aggregate.
    static func aggregateProblem(_ path: String) -> SensorProblem? {
        guard let dot = path.lastIndex(of: "."), path[path.index(after: dot)...].hasPrefix("@") else { return nil }
        let aggregate = path[path.index(after: dot)...]
        guard aggregate == count else {
            return .unsupported("\(aggregate) of \(path[..<dot]): it takes an array's .\(count) alone")
        }
        return .uncountable(path)
    }

    /// Walks the schema, from the root through each object's properties and each array's items.
    private struct Reader {
        /// The schema's definitions, by name.
        let definitions: [String: Any]
        /// The key paths found.
        var paths: [String: Lookup] = [:]
        /// The keys of the objects of each array of objects outside another array.
        var elements: [String: Lookup] = [:]
        /// The arrays of objects outside another array.
        var collections = Set<String>()
        /// Does the walk keep the key paths that can be `nil`?
        let tracksNil: Bool
        /// The key paths that can be left out of a record or null in it, or are below one that can be, when the walk
        /// keeps them (``tracksNil``). An event's payload counts as present, as ``RecordSchema/canBeNil(_:event:)``
        /// decides for the event it isn't.
        var nilable = Set<String>()

        /// - Parameters:
        ///   - definitions: The schema's definitions, by name.
        ///   - tracksNil: Does the walk keep the key paths that can be `nil`?
        init(definitions: [String: Any], tracksNil: Bool) {
            (self.definitions, self.tracksNil) = (definitions, tracksNil)
        }

        /// - Parameters:
        ///   - node: A schema, or a part of one.
        ///   - path: Its key path's components.
        ///   - arrays: How many arrays of objects it's inside.
        ///   - through: The definitions on the way to it, so one that holds itself isn't walked forever.
        ///   - nilable: Can it be left out of the record, or is it below what can be?
        mutating func walk(_ node: [String: Any], path: [String], arrays: Int, through: [String], nilable: Bool) {
            let inArray = arrays > 0
            var node = node, through = through
            if let reference = node["$ref"] as? String {
                let name = String(reference.split(separator: "/").last ?? "")
                guard !through.contains(name), let definition = definitions[name] as? [String: Any] else { return }
                node = definition
                through.append(name)
            }
            let nilable = nilable || Self.isNullable(node)
            if tracksNil, nilable, !path.isEmpty { self.nilable.insert(path.joined(separator: ".")) }
            var scalars = Set<String>(), isObject = false
            /// The only combinator the schema may use: ``JSONSchemaCompiler`` refuses `oneOf` and `allOf`.
            for alternative in node["anyOf"] as? [[String: Any]] ?? [] {
                var resolved = alternative, inner = through
                if let reference = alternative["$ref"] as? String {
                    let name = String(reference.split(separator: "/").last ?? "")
                    guard !inner.contains(name), let definition = definitions[name] as? [String: Any] else { continue }
                    resolved = definition
                    inner.append(name)
                }
                if resolved["properties"] != nil || resolved["type"] as? String == "array" {
                    isObject = isObject || resolved["properties"] != nil
                    walk(resolved, path: path, arrays: arrays, through: inner, nilable: nilable)
                } else {
                    scalars.formUnion(Self.types(of: resolved))
                }
            }
            if let properties = node["properties"] as? [String: Any] {
                isObject = true
                let required = Set(node["required"] as? [String] ?? [])
                /// The event object holds one payload, named for the record's type, and no other.
                let isEvent = path == ["event"] && arrays == 0
                for (key, value) in properties {
                    if let child = value as? [String: Any] {
                        walk(child, path: path + [key], arrays: arrays, through: through,
                             nilable: nilable || !(isEvent || required.contains(key)))
                    }
                }
            }
            let types = Self.types(of: node)
            if types.contains("array"), let items = node["items"] as? [String: Any] {
                let size = path + [RecordSchema.count]
                if Self.isString(items, definitions) {
                    note(path, inArray ? .unsupported("it's inside an array of objects") : .kind(.strings))
                    element(path, arrays, .unsupported("it's an array"))
                } else {
                    if !inArray { collections.insert(path.joined(separator: ".")) }
                    element(path, arrays, .unsupported("it's an array"))
                    walk(items, path: path, arrays: arrays + 1, through: through, nilable: nilable)
                    let count = inArray ? "" : ", whose size is " + size.joined(separator: ".")
                    note(path, .unsupported("it's an array of other than strings" + count))
                }
                /// Its size, which a rule compares as a number, as `NSPredicate` reads it on the record.
                note(size, inArray ? .unsupported("it's inside an array of objects") : .kind(.number))
                return
            }
            scalars.formUnion(types.subtracting(["object"]))
            guard !path.isEmpty else { return }
            if isObject {
                note(path, .unsupported("it's an object"))
                element(path, arrays, .unsupported("it's an object"))
            } else if !scalars.isEmpty {
                note(path, inArray ? .unsupported("it's inside an array of objects") : Self.lookup(of: scalars))
                element(path, arrays, Self.lookup(of: scalars))
            }
        }

        /// Drop the arrays whose items have no keys, as `event.mount.statfs.f_fsid`'s numbers don't, and what their
        /// items were noted as.
        mutating func keepObjectArrays() {
            collections = collections.filter { collection in elements.keys.contains { $0.hasPrefix(collection + ".") } }
            elements = elements.filter { key, _ in collections.contains { key.hasPrefix($0 + ".") } }
        }

        /// Keep what an array of objects' key is, when it's inside one array of objects and no more.
        ///
        /// - Parameters:
        ///   - path: The key path's components.
        ///   - arrays: How many arrays of objects it's inside.
        ///   - lookup: What it is.
        private mutating func element(_ path: [String], _ arrays: Int, _ lookup: Lookup) {
            guard arrays == 1 else { return }
            let key = path.joined(separator: ".")
            if case .kind = elements[key] { return }
            elements[key] = lookup
        }

        /// Keep what a key path is, unless a value it can be compared as is known already.
        ///
        /// - Parameters:
        ///   - path: The key path's components.
        ///   - lookup: What it is.
        private mutating func note(_ path: [String], _ lookup: Lookup) {
            let key = path.joined(separator: ".")
            if case .kind = paths[key] { return }
            paths[key] = lookup
        }

        /// - Parameter scalars: The JSON types a value can have.
        /// - Returns: What a rule compares it as.
        private static func lookup(of scalars: Set<String>) -> Lookup {
            switch scalars.subtracting(["null"]) {
            case ["string"]: .kind(.string)
            case ["integer"], ["number"], ["integer", "number"]: .kind(.number)
            case ["boolean"]: .kind(.boolean)
            case []: .unsupported("it's always null")
            default: .unsupported("its value can be of different kinds")
            }
        }

        /// - Parameter node: A schema.
        /// - Returns: Can its value be null? Its own types say so, or one of its alternatives'.
        private static func isNullable(_ node: [String: Any]) -> Bool {
            types(of: node).contains("null")
                || (node["anyOf"] as? [[String: Any]] ?? []).contains { types(of: $0).contains("null") }
        }

        /// - Parameter node: A schema.
        /// - Returns: The JSON types its `type`, `enum` or `const` names.
        private static func types(of node: [String: Any]) -> Set<String> {
            var types = Set<String>()
            if let type = node["type"] as? String { types.insert(type) }
            if let list = node["type"] as? [String] { types.formUnion(list) }
            for value in (node["enum"] as? [Any] ?? []) + [node["const"]].compactMap({ $0 }) {
                switch value {
                case is String: types.insert("string")
                case is NSNull: types.insert("null")
                case let number as NSNumber where CFGetTypeID(number) == CFBooleanGetTypeID(): types.insert("boolean")
                case is NSNumber: types.insert("number")
                default: break
                }
            }
            return types
        }

        /// - Parameters:
        ///   - node: An array's items.
        ///   - definitions: The schema's definitions.
        /// - Returns: Are they strings?
        private static func isString(_ node: [String: Any], _ definitions: [String: Any]) -> Bool {
            var node = node
            if let reference = node["$ref"] as? String,
               let definition = definitions[String(reference.split(separator: "/").last ?? "")] as? [String: Any] {
                node = definition
            }
            return types(of: node).subtracting(["null"]) == ["string"]
        }
    }
}
