//
//  PredicateText+Subqueries.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/15/26.
//

import Foundation


// MARK: - SUBQUERY variables
extension PredicateText {
    /// The arrays of objects a predicate's `SUBQUERY`s go through with a variable, read in one pass. Each variable's
    /// array is then looked up, rather than searched for again in the text before it, which made a predicate of many
    /// variables cost its length squared.
    public struct SubqueryBindings {
        /// One `SUBQUERY`'s variable and the key path it goes through.
        private struct Binding {
            /// Where the variable it binds ends in the predicate.
            let end: Int
            /// The variable's name, `fd` for `$fd`.
            let variable: String
            /// The key path, `event.exec.fds` in `SUBQUERY(event.exec.fds, $fd, ...)`.
            let path: String
        }

        /// The keyword in any case, as `NSPredicate` reads it, then the key path and the variable as written, as it
        /// binds it.
        private static let pattern = try! NSRegularExpression(pattern: #"(?i:SUBQUERY)\s*\(\s*([\w.]+)\s*,\s*\$(\w+)"#)

        /// Each `SUBQUERY`'s binding, in the order written.
        private let bindings: [Binding]

        /// Read a predicate's bindings.
        ///
        /// - Parameters:
        ///   - text: A predicate.
        ///   - tokens: Its tokens, when they're already read.
        public init(in text: String, tokens: [Token]? = nil) {
            /// The text with each string's characters blanked, so a `SUBQUERY(` in a constant isn't read as one.
            let masked = NSMutableString(string: text)
            for token in tokens ?? PredicateText.tokens(in: text) where token.kind == .string {
                masked.replaceCharacters(in: token.range, with: String(repeating: " ", count: token.range.length))
            }
            bindings = Self.pattern.matches(in: masked as String, range: NSRange(location: 0, length: masked.length))
                .map { Binding(end: NSMaxRange($0.range), variable: masked.substring(with: $0.range(at: 2)),
                               path: masked.substring(with: $0.range(at: 1))) }
        }

        /// The array of objects the last `SUBQUERY` before a place goes through with a variable.
        ///
        /// - Parameters:
        ///   - variable: The variable's name, `fd` for `$fd`.
        ///   - location: Where in the predicate it's read, in UTF-16 units.
        /// - Returns: The array's key path, as `event.exec.fds` in `SUBQUERY(event.exec.fds, $fd, ...)`, or `nil`
        ///   when that's not an array of objects, as for related events.
        public func collection(of variable: String, before location: Int) -> String? {
            guard let binding = bindings.last(where: { $0.variable == variable && $0.end <= location }) else {
                return nil
            }
            return RecordKeyPaths.shared.isCollection(binding.path) ? binding.path : nil
        }
    }

    /// The array of objects the last `SUBQUERY` before the cursor goes through with a variable.
    ///
    /// - Parameters:
    ///   - variable: The variable's name, `fd` for `$fd`.
    ///   - text: The predicate before the cursor.
    /// - Returns: The array's key path, as `event.exec.fds` in `SUBQUERY(event.exec.fds, $fd, ...)`, or `nil` when
    ///   that's not an array of objects, as for related events.
    static func collection(of variable: String, in text: String) -> String? {
        SubqueryBindings(in: text).collection(of: variable, before: (text as NSString).length)
    }

    /// A token's keys as the record has them: a `SUBQUERY` variable's after its array's, `event.exec.fds.fd` for
    /// `$fd.fd` in `SUBQUERY(event.exec.fds, $fd, ...)`.
    ///
    /// - Parameters:
    ///   - token: A key path or variable token.
    ///   - text: The predicate it's in.
    /// - Returns: The keys, and how many of them lead to the array, 0 but for such a variable.
    public static func recordKeys(of token: Token, in text: String) -> (keys: [String], base: Int) {
        recordKeys(of: token, bindings: SubqueryBindings(in: text))
    }

    /// A token's keys as the record has them, with its predicate's bindings already read: what a pass over every
    /// token uses.
    ///
    /// - Parameters:
    ///   - token: A key path or variable token.
    ///   - bindings: Its predicate's `SUBQUERY` bindings.
    /// - Returns: The keys, and how many of them lead to the array, 0 but for such a variable.
    public static func recordKeys(of token: Token, bindings: SubqueryBindings) -> (keys: [String], base: Int) {
        let own = keys(of: token)
        guard token.kind == .variable, let name = token.text.split(separator: ".").first?.dropFirst(),
              let collection = bindings.collection(of: String(name), before: token.range.location)
        else { return (own, 0) }
        let base = collection.split(separator: ".").map(String.init)
        return (base + own, base.count)
    }
}
