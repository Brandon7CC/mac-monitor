//
//  Indicator+TemplateBlanks.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/11/26.
//

import Foundation


// MARK: - A template's blanks
public extension Indicator {
    /// The blanks a template left in its rule to fill, such as `folder` for `"<folder>"`. A blank is a string
    /// constant that's only a name in angle brackets, and only the names the common shapes use count
    /// (``IndicatorTemplate/blankNames``). So a value such as `"<script>"` in an indicator of the user's is never one.
    ///
    /// Each blank's name without its brackets, in the order first seen across the rule's predicates, each once.
    var templateBlanks: [String] {
        Self.bracketedNames(in: rule).filter(IndicatorTemplate.blankNames.contains)
    }

    /// - Parameter rule: A rule.
    /// - Returns: The name of each string in it that's a lowercase name in angle brackets, a lowercase letter then
    ///   lowercase letters and spaces, in the order first seen, each once.
    internal static func bracketedNames(in rule: Rule) -> [String] {
        var seen = Set<String>()
        return rule.predicates.flatMap { PredicateText.tokens(in: $0.predicate) }
            .filter { $0.kind == .string }
            .compactMap { blank(in: $0.text) }
            .filter { seen.insert($0).inserted }
    }

    /// The pattern a blank's text matches, quotes taken off.
    private static let blankPattern = try! NSRegularExpression(pattern: "^<([a-z][a-z ]*)>$")

    /// - Parameter token: A string token's text, with its quotes.
    /// - Returns: The name in its brackets, or `nil` when the string isn't only a name in brackets.
    private static func blank(in token: String) -> String? {
        guard token.count >= 2, let quote = token.first, token.last == quote else { return nil }
        let text = String(token.dropFirst().dropLast())
        let range = NSRange(text.startIndex..., in: text)
        guard let match = blankPattern.firstMatch(in: text, range: range),
              let name = Range(match.range(at: 1), in: text) else { return nil }
        return String(text[name])
    }
}
