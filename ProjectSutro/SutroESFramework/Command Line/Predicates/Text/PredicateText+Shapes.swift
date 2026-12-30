//
//  PredicateText+Shapes.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/11/26.
//

import Foundation


// MARK: - Shapes a completion writes
public extension PredicateText {
    /// The `SUBQUERY` that compares an array of objects' objects one at a time, its variable named as the compiler
    /// names it (``SensorProblem/variable(of:)``), with the cursor after the variable's dot, where its keys complete.
    ///
    /// - Parameter collection: An array of objects' key path, as `event.exec.fds`.
    /// - Returns: `SUBQUERY(event.exec.fds, $fd, $fd. == ).@count > 0`, and the cursor's place in it, in UTF-16 units.
    static func subqueryShape(of collection: String) -> (text: String, caret: Int) {
        let variable = "$" + SensorProblem.variable(of: collection)
        let head = "SUBQUERY(\(collection), \(variable), \(variable)."
        return (head + " == ).@count > 0", (head as NSString).length)
    }

    /// The completions of a word outside a `SUBQUERY`'s variable, with what each writes. An array of objects writes
    /// its `SUBQUERY` shape (``subqueryShape(of:)``), and so does `SUBQUERY`, once for each array, those of an event
    /// the text names first. A key inside an array of objects writes `ANY` before it. Neither is written after `ANY`,
    /// `SOME`, `ALL` or `NONE`, or as a `SUBQUERY`'s array, right after `SUBQUERY(`.
    ///
    /// - Parameters:
    ///   - items: The completions.
    ///   - typed: The word typed.
    ///   - before: The text before the word.
    ///   - audience: What the predicate is for. An indicator's `SUBQUERY` goes only through the arrays the Security
    ///     Extension reads.
    /// - Returns: The completions, the `SUBQUERY` shapes before the keyword.
    internal static func shaped(_ items: [Completion.Item], typed: String, before: String,
                                for audience: PredicateAudience) -> [Completion.Item] {
        guard before.range(of: #"(?i)SUBQUERY\s*\(\s*$"#, options: .regularExpression) == nil else { return items }
        let hasModifier = before.range(of: #"(?i)\b(?:ANY|SOME|ALL|NONE)\s+$"#, options: .regularExpression) != nil
        let shapes = subqueryCollections(for: audience, in: before).map { collection in
            let shape = subqueryShape(of: collection)
            return Completion.Item(word: shape.text, kind: .keyword, type: "",
                                   summary: RecordKeyPaths.shared.nodes[collection]?.summary, caret: shape.caret)
        }
        var shaped = typed == "SUBQUERY" ? shapes : []
        for item in items {
            if item.kind == .keyword, item.word == "SUBQUERY" { shaped += shapes }
            guard item.kind == .key else {
                shaped.append(item)
                continue
            }
            if RecordSchema.collections.contains(item.word), !hasModifier {
                let shape = subqueryShape(of: item.word)
                shaped.append(Completion.Item(word: item.word, kind: item.kind, type: item.type, summary: item.summary,
                                              text: shape.text, caret: shape.caret))
            } else if !hasModifier, RecordSchema.collection(containing: item.word) != nil, !item.word.contains("@") {
                shaped.append(Completion.Item(word: item.word, kind: item.kind, type: item.type, summary: item.summary,
                                              text: "ANY " + item.word))
            } else {
                shaped.append(item)
            }
        }
        return shaped
    }

    /// - Parameters:
    ///   - audience: What the predicate is for.
    ///   - text: The predicate's text.
    /// - Returns: The arrays of objects a `SUBQUERY` goes through, sorted, those under an event the text names first.
    ///   An indicator's leaves out those the Security Extension doesn't read, such as `indicators`.
    private static func subqueryCollections(for audience: PredicateAudience, in text: String) -> [String] {
        let collections = RecordSchema.collections.sorted().filter { collection in
            guard audience == .indicator else { return true }
            if case .kind = RecordSchema.lookup(collection + "." + RecordSchema.count) { return true }
            return false
        }
        let isNamed = { (collection: String) in
            collection.hasPrefix("event.") && text.contains(collection.split(separator: ".").prefix(2)
                .joined(separator: "."))
        }
        return collections.filter(isNamed) + collections.filter { !isNamed($0) }
    }
}
