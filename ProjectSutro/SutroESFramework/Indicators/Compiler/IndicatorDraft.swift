//
//  IndicatorDraft.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 11/8/26.
//

import Foundation
import EndpointSecurity


// MARK: - Drafts
/// A predicate as ``IndicatorCompiler`` reads it, before it's laid out as an ``IndicatorProgram``: a tree of the
/// parts the Security Extension evaluates, each checked as it's read.
indirect enum IndicatorDraft: Equatable {
    /// True when every child is.
    case and([IndicatorDraft])
    /// True when any child is.
    case or([IndicatorDraft])
    /// True when its child isn't.
    case not(IndicatorDraft)
    /// `TRUEPREDICATE` or `FALSEPREDICATE`.
    case truth(Bool)
    /// A field compared with constants.
    case compare(Comparison)
    /// The event's type `==`, `!=` or `IN` these, by number.
    case eventType(IndicatorProgram.Operator, [Int])
    /// A field compared with another field of the same event (`IndicatorDraft+Fields.swift`).
    case compareFields(FieldComparison)
    /// How many of a collection's objects hold for a predicate, compared with a whole number.
    case subquery(Subquery)

    /// `SUBQUERY(event.exec.fds, $fd, $fd.fd == 0).@count > 0`: a collection's count of the objects its conditions
    /// hold for, compared with a whole number.
    struct Subquery: Equatable {
        /// The collection's `.@count`, `nil` when the event has no collection.
        let count: IndicatorField
        /// How the count is compared: `==`, `!=` or an ordering.
        let op: IndicatorProgram.Operator
        /// The number it's compared with.
        let number: Int32
        /// The conditions, on one object at a time, whose fields are its objects' keys
        /// (``IndicatorField/element(_:)``).
        let conditions: IndicatorDraft
    }

    /// A field compared with constants.
    struct Comparison: Equatable {
        /// The field.
        let field: IndicatorField
        /// The operator.
        let op: IndicatorProgram.Operator
        /// Its options.
        let options: IndicatorProgram.Options
        /// `ANY` of an array's values?
        let isAny: Bool
        /// One constant, a set for `IN`, or a `LIKE` pattern.
        let constants: [Constant]
    }

    /// A comparison's constant.
    enum Constant: Equatable {
        /// `nil`.
        case null
        /// A string, in native UTF-8, and as the predicate holds it, for Foundation's comparisons.
        case string(String, NSString)
        /// A number, and whether it's whole.
        case number(Double, isInteger: Bool)
    }
}


// MARK: - Reading a predicate
extension IndicatorDraft {
    /// A comparison as a problem names it, written only when there's a problem: writing a predicate's format costs
    /// more than reading it.
    struct Part: CustomStringConvertible {
        /// The comparison.
        let comparison: NSComparisonPredicate

        /// The comparison as `NSPredicate` writes it.
        var description: String { comparison.predicateFormat }

        /// The problem with an array compared whole. `ANY` compares its values, and an array of the record has a
        /// size, its `.@count`. An ancestor's list has none, as a record doesn't have it.
        ///
        /// - Parameters:
        ///   - field: The array.
        ///   - values: What `ANY` compares its values with, or "".
        /// - Returns: The problem.
        func wholeArray(_ field: IndicatorField, _ values: String = "") -> SensorProblem {
            let size = field.lineageOffset == nil ? " and whose size is \(field.path).\(RecordSchema.count)" : ""
            return .mismatchedTypes("\(field.path) is an array, whose values ANY compares\(values)\(size), in \(self)")
        }
    }

    /// Reads a parsed predicate into a draft, counting its nodes.
    struct Builder {
        /// The nodes read so far.
        private(set) var nodes = 0
        /// The `SUBQUERY` being read: its variable and its collection's key path.
        private var subquery: (variable: String, collection: String)?
        /// Each direct field by its key path, as Foundation holds strings, so the parsed key paths aren't bridged to
        /// look up. Any other key path is a record field (``IndicatorField/record(_:)``).
        private static let fields = Dictionary(uniqueKeysWithValues: IndicatorField.allCases.map {
            (NSString(string: $0.path), $0)
        })

        /// - Parameter predicate: A parsed predicate, or a part of one.
        /// - Returns: Its draft.
        /// - Throws: ``SensorProblem`` for the first part the Security Extension can't evaluate.
        mutating func draft(_ predicate: NSPredicate) throws -> IndicatorDraft {
            nodes += 1
            guard nodes <= IndicatorCompiler.maxNodes else { throw SensorProblem.tooManyNodes }
            switch predicate {
            case let compound as NSCompoundPredicate:
                var parts: [IndicatorDraft] = []
                for case let part as NSPredicate in compound.subpredicates { parts.append(try draft(part)) }
                switch compound.compoundPredicateType {
                case .and: return .and(parts)
                case .or: return .or(parts)
                case .not where parts.count == 1: return .not(parts[0])
                default: throw SensorProblem.unsupported(compound.predicateFormat)
                }
            case let comparison as NSComparisonPredicate:
                return try draft(comparison)
            default:
                switch predicate.predicateFormat {
                case "TRUEPREDICATE": return .truth(true)
                case "FALSEPREDICATE": return .truth(false)
                default: throw SensorProblem.unsupported(predicate.predicateFormat)
                }
            }
        }

        /// - Parameter comparison: A comparison.
        /// - Returns: Its draft: a comparison of a field, or of the event's type, or a `SUBQUERY`, which `ANY` of a key
        ///   inside an array of objects is (``NSComparisonPredicate/anyAsSubquery(of:)``).
        /// - Throws: ``SensorProblem`` when the Security Extension can't evaluate it.
        private mutating func draft(_ comparison: NSComparisonPredicate) throws -> IndicatorDraft {
            if subquery == nil, let test = PredicateEventTypes.payloadTest(comparison) {
                let type = Int(eventStringToType(from: test.name).rawValue)
                return .eventType(test.isPresent ? .equalTo : .notEqualTo, [type])
            }
            if comparison.leftExpression.operandIsSubquery {
                return try draftSubquery(comparison)
            }
            /// `ANY` of a key inside an array of objects is its `SUBQUERY`, and compiles to the same program.
            if subquery == nil, let lowered = comparison.anyAsSubquery() {
                return try draftSubquery(lowered)
            }
            if comparison.rightExpression.operandIsSubquery {
                throw SensorProblem.unsupported("\(comparison.predicateFormat): a SUBQUERY's .@count goes on the left, "
                                                + "compared with a whole number")
            }
            if subquery != nil, ![.constantValue, .aggregate].contains(comparison.rightExpression.expressionType) {
                throw SensorProblem.unsupported("\(comparison.predicateFormat) inside a SUBQUERY: its conditions "
                                                + "compare its objects' keys with constants")
            }
            if comparison.rightExpression.expressionType == .keyPath {
                return .compareFields(try FieldComparison(comparison))
            }
            let part = Part(comparison: comparison)
            let isAny: Bool
            switch comparison.comparisonPredicateModifier {
            case .direct: isAny = false
            case .any: isAny = true
            default: throw SensorProblem.unsupported("ALL, in \(part)")
            }
            let op = try Self.operator(of: comparison)
            let options = try Self.options(of: comparison)
            let field = try field(of: comparison.leftExpression, in: part)
            let constants = try Self.constants(of: comparison.rightExpression, isSet: op == .in, part: part)
            if field == .esEventType, let named = Self.macMonitorEvent(in: constants) {
                throw SensorProblem.noEventType(named.name)
            }
            if field == .esEventType, !isAny, options.isEmpty, [.equalTo, .notEqualTo, .in].contains(op),
               let types = Self.eventTypes(constants) {
                return .eventType(op, types)
            }
            try Self.check(field, op, options, isAny: isAny, constants, part: part)
            return .compare(Comparison(field: field, op: op, options: options, isAny: isAny, constants: constants))
        }

        /// - Parameters:
        ///   - left: A comparison's left side.
        ///   - part: The comparison, for a problem.
        /// - Returns: The field it names: a key path of the record, or in a `SUBQUERY`, a key of its objects, as
        ///   `$fd.fd`.
        /// - Throws: ``SensorProblem`` for anything else, a key path of the record in a `SUBQUERY` among them.
        private func field(of left: NSExpression, in part: Part) throws -> IndicatorField {
            guard let subquery else {
                guard left.expressionType == .keyPath else { throw SensorProblem.unsupported("\(left), in \(part)") }
                return try Self.field(at: left.keyPath)
            }
            guard let key = left.keyPath(of: subquery.variable) else {
                throw SensorProblem.unsupported("\(left) inside a SUBQUERY, in \(part): its conditions compare "
                                                + "its objects' keys, as $\(subquery.variable).key")
            }
            return try IndicatorField.element(subquery.collection + "." + key)
        }

        /// Read `SUBQUERY(collection, $x, conditions).@count` compared with a whole number.
        ///
        /// - Parameter comparison: The comparison, whose left side is the `SUBQUERY`'s `.@count`.
        /// - Returns: Its draft.
        /// - Throws: ``SensorProblem`` for a `SUBQUERY` inside another, one of what isn't a collection the Security
        ///   Extension reads, other than its `.@count`, and a count compared with other than a whole number by `==`,
        ///   `!=` or an ordering.
        private mutating func draftSubquery(_ comparison: NSComparisonPredicate) throws -> IndicatorDraft {
            let part = Part(comparison: comparison)
            let left = comparison.leftExpression, expression = left.operand
            guard subquery == nil else { throw SensorProblem.unsupported("a SUBQUERY inside another, in \(part)") }
            guard left.function == "valueForKeyPath:", left.arguments?.first?.namedKeyPath == RecordSchema.count,
                  let collection = (expression.collection as? NSExpression)?.namedKeyPath else {
                throw SensorProblem.unsupported("\(left), in \(part): a SUBQUERY is compared by its .@count")
            }
            guard RecordSchema.collections.contains(collection), case .kind = RecordSchema.lookup(collection + "."
                + RecordSchema.count) else {
                if case .unsupported(let reason) = RecordSchema.lookup(collection) {
                    throw SensorProblem.unservedKind(collection, reason)
                }
                throw SensorProblem.unsupported("SUBQUERY over \(collection), in \(part): it goes over an array of "
                                                + "objects, as event.exec.fds")
            }
            let op = try Self.operator(of: comparison)
            guard comparison.comparisonPredicateModifier == .direct, comparison.options.isEmpty,
                  ![.in, .beginsWith, .endsWith, .contains, .like].contains(op) else {
                throw SensorProblem.unsupported("\(comparison.predicateOperatorType == .in ? "IN" : "that"), in "
                                                + "\(part): a SUBQUERY's .@count is compared with a whole number")
            }
            let right = comparison.rightExpression
            guard right.expressionType == .constantValue, let number = right.constantValue as? NSNumber,
                  CFGetTypeID(number) != CFBooleanGetTypeID(), let whole = Int32(exactly: number.doubleValue),
                  whole >= 0 else {
                throw SensorProblem.mismatchedTypes("a SUBQUERY's .@count compares with a whole number from 0 "
                                                    + "to \(Int32.max), in \(part)")
            }
            subquery = (expression.variable, collection)
            defer { subquery = nil }
            let conditions = try draft(expression.predicate)
            return .subquery(Subquery(count: try IndicatorField.record(collection + "." + RecordSchema.count),
                                      op: op, number: whole, conditions: conditions))
        }

        /// - Parameter keyPath: A key path, as a predicate names it.
        /// - Returns: Its field: a direct one, looked up without bridging the key path, or a record field.
        /// - Throws: ``SensorProblem`` for a key path the record doesn't have, or whose value can't be compared on its
        ///   own (``IndicatorField/record(_:)``).
        static func field(at keyPath: String) throws(SensorProblem) -> IndicatorField {
            if let field = Self.fields[keyPath as NSString] { return field }
            return try IndicatorField.record(keyPath)
        }

        /// - Parameter comparison: A comparison.
        /// - Returns: Its operator.
        /// - Throws: ``SensorProblem`` for `MATCHES`, `BETWEEN` and a custom selector.
        static func `operator`(of comparison: NSComparisonPredicate) throws -> IndicatorProgram.Operator {
            switch comparison.predicateOperatorType {
            case .equalTo: return .equalTo
            case .notEqualTo: return .notEqualTo
            case .lessThan: return .lessThan
            case .lessThanOrEqualTo: return .lessThanOrEqualTo
            case .greaterThan: return .greaterThan
            case .greaterThanOrEqualTo: return .greaterThanOrEqualTo
            case .in: return .in
            case .beginsWith: return .beginsWith
            case .endsWith: return .endsWith
            case .contains: return .contains
            case .like: return .like
            case .matches: throw SensorProblem.unsupported("MATCHES, in \(comparison.predicateFormat)")
            case .between: throw SensorProblem.unsupported("BETWEEN, in \(comparison.predicateFormat)")
            default: throw SensorProblem.unsupported(comparison.predicateFormat)
            }
        }

        /// - Parameter comparison: A comparison.
        /// - Returns: Its options.
        /// - Throws: ``SensorProblem`` for any but `[c]` and `[d]`.
        static func options(of comparison: NSComparisonPredicate) throws -> IndicatorProgram.Options {
            let known: NSComparisonPredicate.Options = [.caseInsensitive, .diacriticInsensitive]
            guard comparison.options.isSubset(of: known) else {
                throw SensorProblem.unsupported("options other than [c] and [d], in \(comparison.predicateFormat)")
            }
            var options: IndicatorProgram.Options = []
            if comparison.options.contains(.caseInsensitive) { options.insert(.caseInsensitive) }
            if comparison.options.contains(.diacriticInsensitive) { options.insert(.diacriticInsensitive) }
            return options
        }

        /// - Parameters:
        ///   - expression: A comparison's right side.
        ///   - isSet: Is it `IN`'s, which takes a set?
        ///   - part: The comparison, for a problem.
        /// - Returns: Its constants.
        /// - Throws: ``SensorProblem`` for anything but a constant, or a set of them for `IN`.
        private static func constants(of expression: NSExpression, isSet: Bool, part: Part) throws -> [Constant] {
            let objects: [Any?]
            switch expression.expressionType {
            case .constantValue where isSet:
                guard let array = (expression.constantValue as? NSArray).map(Array.init)
                        ?? (expression.constantValue as? NSSet)?.allObjects else {
                    throw SensorProblem.unsupported("IN without a set, in \(part)")
                }
                objects = array
            case .constantValue:
                objects = [expression.constantValue]
            case .aggregate where isSet:
                guard let members = expression.constantMembers else {
                    throw SensorProblem.unsupported("a set of other than constants, in \(part)")
                }
                objects = members
            default:
                throw SensorProblem.unsupported("\(expression), in \(part): it compares a field with constants, "
                                                + "or with another key path")
            }
            return try objects.map { try constant($0, part: part) }
        }

        /// - Parameters:
        ///   - object: A constant, as `NSPredicate` parsed it.
        ///   - part: The comparison, for a problem.
        /// - Returns: The constant.
        /// - Throws: ``SensorProblem`` for anything but `nil`, a string or a number, a string over
        ///   ``IndicatorCompiler/maxConstantBytes``, and a number that isn't whole within ±2^53 or finite.
        private static func constant(_ object: Any?, part: Part) throws -> Constant {
            switch object {
            case nil, is NSNull:
                return .null
            case let held as NSString:
                /// Read once as native UTF-8, rather than through the bridge at every look.
                var string = held as String
                string.makeContiguousUTF8()
                guard string.utf8.count <= IndicatorCompiler.maxConstantBytes else {
                    throw SensorProblem.constantTooLong(string.utf8.count)
                }
                return .string(string, held.copy() as? NSString ?? NSString(string: string))
            case let number as NSNumber where CFGetTypeID(number) == CFBooleanGetTypeID():
                return .number(number.boolValue ? 1 : 0, isInteger: true)
            case let number as NSNumber:
                let value = number.doubleValue
                guard value.isFinite else { throw SensorProblem.unrepresentableNumber(number.stringValue) }
                guard !["f", "d"].contains(String(cString: number.objCType)) else {
                    return .number(value, isInteger: false)
                }
                /// A whole number a `Double` holds exactly: 2^53 + 1 reads as 2^53.
                guard value.magnitude <= IndicatorCompiler.maxInteger, let integer = Int64(exactly: value),
                      NSNumber(value: integer).isEqual(to: number) else {
                    throw SensorProblem.unrepresentableNumber(number.stringValue)
                }
                return .number(value, isInteger: true)
            default:
                throw SensorProblem.unsupported("the constant \(String(describing: object)), in \(part)")
            }
        }

        /// - Parameter constants: An `es_event_type` comparison's constants.
        /// - Returns: The first Mac Monitor event they name, whose record has no `es_event_type`, or `nil`.
        private static func macMonitorEvent(in constants: [Constant]) -> MacMonitorEvent? {
            for case .string(let name, _) in constants {
                if let event = MacMonitorEvent(name: name) { return event }
            }
            return nil
        }

        /// - Parameter constants: An `es_event_type` comparison's constants.
        /// - Returns: The types they name, by number, when each is a type this build knows.
        private static func eventTypes(_ constants: [Constant]) -> [Int]? {
            let types = constants.map { constant -> Int? in
                guard case .string(let name, _) = constant else { return nil }
                let type = eventStringToType(from: name)
                return type == ES_EVENT_TYPE_LAST ? nil : Int(type.rawValue)
            }
            return types.contains(nil) ? nil : types.compactMap { $0 }
        }

        /// Refuse a comparison whose constants aren't of its field's kind, or that the kind can't take.
        ///
        /// - Parameters:
        ///   - field: The field.
        ///   - op: The operator.
        ///   - options: The options.
        ///   - isAny: Is it `ANY`?
        ///   - constants: The constants.
        ///   - part: The comparison, for a problem.
        /// - Throws: ``SensorProblem`` when it's refused.
        private static func check(_ field: IndicatorField, _ op: IndicatorProgram.Operator,
                                  _ options: IndicatorProgram.Options, isAny: Bool, _ constants: [Constant],
                                  part: Part) throws {
            switch (field.kind, isAny) {
            case (.strings, false):
                throw part.wholeArray(field)
            case (.string, true), (.number, true), (.boolean, true):
                throw SensorProblem.unsupported("ANY of \(field.path), which isn't an array, in \(part)")
            default: break
            }
            let isString = field.kind == .string || field.kind == .strings
            for constant in constants {
                switch constant {
                case .null where op == .equalTo || op == .notEqualTo: break
                case .null: throw SensorProblem.unsupported("nil with \(IndicatorProgram.symbol(of: op)), in \(part)")
                case .string where !isString, .number where isString:
                    throw SensorProblem.mismatchedTypes(part.description)
                default: break
                }
            }
            let ordering: [IndicatorProgram.Operator] = [.lessThan, .lessThanOrEqualTo, .greaterThan,
                                                         .greaterThanOrEqualTo]
            if isString, ordering.contains(op) { throw SensorProblem.unsupported("ordering strings, in \(part)") }
            if !isString, [.beginsWith, .endsWith, .contains, .like].contains(op) {
                throw SensorProblem.mismatchedTypes(part.description)
            }
            if !isString, !options.isEmpty { throw SensorProblem.unsupported("[c] or [d] on a number, in \(part)") }
            if op == .like, case .string(let pattern, _) = constants.first,
               pattern.contains(where: { !$0.isASCII || $0 == "?" || $0 == "\\" }) {
                throw SensorProblem.unsupportedPattern(IndicatorValue.literal(pattern[...]))
            }
        }
    }
}
