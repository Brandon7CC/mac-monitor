//
//  NSComparisonPredicate+Lists.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/11/26.
//

import Foundation


// MARK: - ANY of a key inside a list of objects
extension NSComparisonPredicate {
    /// `ANY` of a key of an array of objects' objects, as the one-condition `SUBQUERY` that means it:
    /// `ANY event.exec.fds.type == "PROX_FDTYPE_PIPE"` is `SUBQUERY(event.exec.fds, $fd, $fd.type ==
    /// "PROX_FDTYPE_PIPE").@count > 0`, with the same operator, options and constants.
    ///
    /// The compiler reads it so (``IndicatorCompiler``), and so does a predicate evaluated on a record
    /// (``StreamFilter/Predicate``), so both decide alike. `ANY` alone reads an object without the key as `NSNull`,
    /// which isn't `nil`, so `ANY event.exec.fds.pipe.pipe_id == nil` would never hold.
    ///
    /// `NOT ANY` and `NONE`, which `NSPredicate` reads as `NOT ANY`, are `NOT` of it: no object holds. `ALL` isn't
    /// changed.
    ///
    /// - Parameter variable: A related events `SUBQUERY`'s variable, as `e`, to read `ANY $e.event.exec.fds.type` as
    ///   `SUBQUERY($e.event.exec.fds, $fd, ...)`, or `nil` for a key path of the record.
    /// - Returns: The `SUBQUERY`'s count compared with 0, or `nil` when it isn't `ANY` of a key path inside an array of
    ///   objects (``RecordSchema/collections``) compared with a constant or a set of them.
    func anyAsSubquery(of variable: String? = nil) -> NSComparisonPredicate? {
        let left = leftExpression, right = rightExpression
        let path = variable.map { left.keyPath(of: $0) } ?? (left.expressionType == .keyPath ? left.namedKeyPath : nil)
        guard comparisonPredicateModifier == .any, predicateOperatorType != .customSelector, let path,
              let collection = RecordSchema.collection(containing: path),
              right.expressionType == .constantValue || right.constantMembers != nil else { return nil }
        let key = String(path.dropFirst(collection.count + 1))
        guard !key.contains("@") else { return nil }
        let item = SensorProblem.variable(of: collection), root = variable.map { "$\($0)." } ?? ""
        /// An item named as the related event's variable would hide it, so `NSPredicate`'s own `ANY` stays.
        guard item != variable else { return nil }
        /// Parsed, so `$fd.type` and `.@count` are the expressions `NSPredicate` itself makes of them.
        let format = "SUBQUERY(\(root)\(ValuePredicate.keyPath(collection)), $\(item), "
            + "$\(item).\(ValuePredicate.keyPath(key)) == nil).@count > 0"
        guard let template = try? PredicateBridge.predicate(withFormat: format) as? NSComparisonPredicate,
              template.leftExpression.operandIsSubquery else { return nil }
        let count = template.leftExpression, shape = count.operand
        guard let items = shape.collection as? NSExpression,
              let element = (shape.predicate as? NSComparisonPredicate)?.leftExpression else { return nil }
        let condition = NSComparisonPredicate(leftExpression: element, rightExpression: right, modifier: .direct,
                                              type: predicateOperatorType, options: options)
        let subquery = NSExpression(forSubquery: items, usingIteratorVariable: item, predicate: condition)
        return NSComparisonPredicate(
            leftExpression: NSExpression(forFunction: subquery, selectorName: count.function,
                                         arguments: count.arguments ?? []),
            rightExpression: template.rightExpression, modifier: .direct, type: .greaterThan, options: [])
    }
}


extension NSPredicate {
    /// The same predicate with each `ANY` of a key inside an array of objects read as its `SUBQUERY`
    /// (``NSComparisonPredicate/anyAsSubquery(of:)``), at any depth of `AND`, `OR` and `NOT`.
    ///
    /// - Parameter variable: A related events `SUBQUERY`'s variable, whose event's key paths it reads, or `nil` for
    ///   the record's.
    /// - Returns: The predicate, itself when it has none.
    func loweringAnyInsideLists(of variable: String? = nil) -> NSPredicate {
        switch self {
        case let compound as NSCompoundPredicate:
            let parts = compound.subpredicates.compactMap { $0 as? NSPredicate }
            let lowered = parts.map { $0.loweringAnyInsideLists(of: variable) }
            guard zip(parts, lowered).contains(where: { $0 !== $1 }) else { return self }
            return NSCompoundPredicate(type: compound.compoundPredicateType, subpredicates: lowered)
        case let comparison as NSComparisonPredicate:
            return comparison.anyAsSubquery(of: variable) ?? self
        default:
            return self
        }
    }
}
