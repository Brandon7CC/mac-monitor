//
//  NSExpression+Walking.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 10/26/26.
//

import Foundation


// MARK: - Walking expressions
extension NSExpression {
    /// The expressions it reads to get its value: a function's operand and arguments, an aggregate's members, a set
    /// operation's sides. `$e.path`'s and `SUBQUERY(...).@count`'s key path is a name, read from nothing, and a
    /// `SUBQUERY`'s conditions read its own variable, so neither is one.
    var subexpressions: [NSExpression] {
        switch expressionType {
        case .function where function == "valueForKeyPath:": return [operand]
        case .function: return [operand] + (arguments ?? [])
        case .aggregate: return collection as? [NSExpression] ?? []
        case .unionSet, .intersectSet, .minusSet: return [left, right]
        default: return []
        }
    }

    /// - Parameter test: A test of one expression.
    /// - Returns: Does it pass for this expression, or for one it reads, at any depth?
    func contains(where test: (NSExpression) -> Bool) -> Bool {
        test(self) || subexpressions.contains { $0.contains(where: test) }
    }

    /// Rebuild a function, an aggregate or a set operation over other expressions. Whatever rewrites a predicate's
    /// expressions goes through here, so it reaches every place one can nest.
    ///
    /// - Parameter transform: Gives the expression to read in place of one it reads.
    /// - Returns: The same kind of expression reading what `transform` gave, or itself when it's of another kind.
    /// - Throws: What `transform` throws.
    func replacingSubexpressions(_ transform: (NSExpression) throws -> NSExpression) rethrows -> NSExpression {
        switch expressionType {
        case .function:
            return NSExpression(forFunction: try transform(operand), selectorName: function,
                                arguments: try (arguments ?? []).map(transform))
        case .aggregate:
            return NSExpression(forAggregate: try (collection as? [NSExpression] ?? []).map(transform))
        case .unionSet:
            return NSExpression(forUnionSet: try transform(left), with: try transform(right))
        case .intersectSet:
            return NSExpression(forIntersectSet: try transform(left), with: try transform(right))
        case .minusSet:
            return NSExpression(forMinusSet: try transform(left), with: try transform(right))
        default:
            return self
        }
    }

    /// Is it `SUBQUERY(...).@count`, a function of a `SUBQUERY`?
    var operandIsSubquery: Bool {
        expressionType == .function && operand.expressionType == .subquery
    }

    /// - Parameter variable: A `SUBQUERY`'s variable's name.
    /// - Returns: `path` for `$variable.path`, else `nil`.
    func keyPath(of variable: String) -> String? {
        guard expressionType == .function, function == "valueForKeyPath:", operand.expressionType == .variable,
              operand.variable == variable else { return nil }
        return arguments?.first?.namedKeyPath
    }

    /// The kind of the `path` in `$variable.path`, which `ExpressionType` has no case for.
    private static let keyPathSpecifier: UInt = 10

    /// The key path it names, or `nil` when it names none. `keyPath` raises for an expression of any other kind,
    /// such as the constant in `FUNCTION($e, 'valueForKeyPath:', 'path')`, and Swift can't catch that: whatever
    /// reads a key path from a predicate someone typed, without having checked its kind, reads it here.
    var namedKeyPath: String? {
        expressionType == .keyPath || expressionType.rawValue == Self.keyPathSpecifier ? keyPath : nil
    }

    /// The constants of a set written in a predicate, as `{"a", "b"}` is, or `nil` for anything else, a set with a
    /// member that isn't a constant included: `constantValue` raises for one, as `keyPath` does.
    var constantMembers: [Any?]? {
        guard expressionType == .aggregate, let members = collection as? [NSExpression],
              members.allSatisfy({ $0.expressionType == .constantValue }) else { return nil }
        return members.map(\.constantValue)
    }
}


// MARK: - Walking predicates
extension NSPredicate {
    /// - Parameter test: A test of one expression.
    /// - Returns: Does it pass for an expression one of its comparisons reads, at any depth?
    func contains(where test: (NSExpression) -> Bool) -> Bool {
        switch self {
        case let compound as NSCompoundPredicate:
            return compound.subpredicates.contains { ($0 as? NSPredicate)?.contains(where: test) ?? false }
        case let comparison as NSComparisonPredicate:
            return comparison.leftExpression.contains(where: test) || comparison.rightExpression.contains(where: test)
        default:
            return false
        }
    }
}


// MARK: - Nesting depth
extension NSPredicate {
    /// How deep its conditions and expressions nest, counted without recursion and only to one past `limit`: a
    /// hostile predicate, as `1 + 1 + ...` is, can nest deep enough to overflow a recursive walk, or its own
    /// `predicateFormat`, on a dispatch queue's stack. Each kind of expression is read only through what that kind
    /// has, since the other accessors raise.
    ///
    /// - Parameter limit: The most levels worth counting.
    /// - Returns: Its depth, or `limit + 1` when it's deeper than `limit`.
    func nestingDepth(upTo limit: Int) -> Int {
        var pending: [(node: AnyObject, depth: Int)] = [(self, 1)]
        var deepest = 0
        while let (node, depth) = pending.popLast() {
            deepest = max(deepest, depth)
            guard deepest <= limit else { return limit + 1 }
            pending += Self.children(of: node).map { ($0, depth + 1) }
        }
        return deepest
    }

    /// - Parameter node: A predicate or an expression.
    /// - Returns: The predicates and expressions it holds.
    private static func children(of node: AnyObject) -> [AnyObject] {
        switch node {
        case let compound as NSCompoundPredicate:
            return compound.subpredicates.compactMap { $0 as? NSPredicate }
        case let comparison as NSComparisonPredicate:
            return [comparison.leftExpression, comparison.rightExpression]
        case let expression as NSExpression:
            switch expression.expressionType {
            case .function: return [expression.operand] + (expression.arguments ?? [])
            case .aggregate: return expression.collection as? [NSExpression] ?? []
            case .subquery:
                let collection: [AnyObject] = (expression.collection as? NSExpression).map { [$0] } ?? []
                return [expression.predicate] + collection
            case .unionSet, .intersectSet, .minusSet: return [expression.left, expression.right]
            case .conditional: return [expression.predicate, expression.true, expression.false]
            case .block: return expression.arguments ?? []
            default: return []
            }
        default:
            return []
        }
    }
}
