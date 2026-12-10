//
//  PredicateText+Collections.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - Collections in a predicate's text
public extension PredicateText {
    /// Where each `$name` that names one of the collections is, which the predicate editor colors as a collection:
    /// outside the predicate's strings, with no key after it, and not a variable of its `SUBQUERY`s, which hides a
    /// collection of its name.
    ///
    /// - Parameters:
    ///   - text: A predicate.
    ///   - collections: The Mac's collections.
    /// - Returns: Each `$name`'s range, `$` included, in order.
    static func collectionRanges(in text: String, of collections: IndicatorCollections) -> [NSRange] {
        guard !collections.isEmpty, text.utf8.contains(UInt8(ascii: "$")) else { return [] }
        let variables = IndicatorCollections.UseScan(text).variables
        return tokens(in: text).compactMap { token in
            guard token.kind == .variable, !token.text.contains(".") else { return nil }
            let name = String(token.text.dropFirst())
            return collections[name] != nil && !variables.contains(name) ? token.range : nil
        }
    }

    /// What completes a collection's name being typed right after an uppercase `IN`, the one way a predicate uses a
    /// collection: `$launch_folders` for `$lau` in `target_path IN $lau`, and every collection's for `$` alone. A
    /// name the predicate's `SUBQUERY`s give a variable isn't offered, since it can't name a collection there.
    ///
    /// - Parameters:
    ///   - text: A predicate.
    ///   - location: Where the name ends, the cursor.
    ///   - collections: The Mac's collections.
    /// - Returns: The name, `$` included, and its completions, or `nil` when it isn't a collection's place or none
    ///   completes it.
    static func collectionCompletions(in text: String, at location: Int,
                                      of collections: IndicatorCollections) -> Completion? {
        let string = text as NSString
        guard !collections.isEmpty, location <= string.length else { return nil }
        var start = location
        while start > 0, let scalar = Unicode.Scalar(string.character(at: start - 1)),
              nameCharacters.contains(scalar) {
            start -= 1
        }
        guard start > 0, string.character(at: start - 1) == 0x24 else { return nil }
        start -= 1
        let tokens = tokens(in: text)
        guard !tokens.contains(where: { $0.kind == .string && NSLocationInRange(start, $0.range) }),
              let keyword = tokens.last(where: { NSMaxRange($0.range) <= start }),
              keyword.kind == .keyword, keyword.text == "IN",
              string.substring(with: NSRange(location: NSMaxRange(keyword.range),
                                             length: start - NSMaxRange(keyword.range)))
                .allSatisfy(\.isWhitespace) else { return nil }
        let range = NSRange(location: start, length: location - start)
        let typed = string.substring(with: range).lowercased()
        let variables = IndicatorCollections.UseScan(text).variables
        let items = collections.all.filter { !variables.contains($0.name) }.map { collection in
            Completion.Item(word: "$" + collection.name, kind: .collection, type: "collection",
                            summary: summary(of: collection))
        }.filter { $0.word.hasPrefix(typed) && $0.word != typed }
        return items.isEmpty ? nil : Completion(range: range, items: items)
    }

    /// What a collection's name has after its `$`: an ASCII letter, digit or underscore.
    private static let nameCharacters = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyz"
                                                     + "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")

    /// - Parameter collection: A collection.
    /// - Returns: What the completion list says of it: its description, then how many entries it has.
    private static func summary(of collection: IndicatorCollection) -> String {
        let count = collection.entries.count == 1 ? "1 entry." : "\(collection.entries.count) entries."
        return collection.description.isEmpty ? count : collection.description + " " + count
    }
}
