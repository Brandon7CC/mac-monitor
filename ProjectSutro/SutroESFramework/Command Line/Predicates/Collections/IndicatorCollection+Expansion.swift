//
//  IndicatorCollection+Expansion.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - Comparisons
extension IndicatorCollection.Entry.Kind {
    /// Root's home folder, as Endpoint Security names it.
    static let rootHome = "/private/var/root"

    /// One comparison an entry expands to: its operator, what goes before and after the entry's value in the
    /// constant it compares with, and what goes before it in a pattern that must not match as well.
    struct Comparison: Hashable, Sendable {
        let `operator`: String
        let before: String
        let after: String
        /// What goes before the value in the same pattern one folder deeper, which must not match, or `nil`.
        var unlessBefore: String? = nil
    }

    /// The comparisons an entry of this kind expands to, as the indicators repository's `collection.py` writes them.
    /// A literal's is used only when a collection's literals aren't joined into one `IN` set. A home kind's
    /// `/Users/*/` is one user's folder: its `*` could run across a slash, so the same pattern with `/Users/*/*/`
    /// must not match. That also leaves out a path that repeats the value deeper down.
    var comparisons: [Comparison] {
        let root = Self.rootHome + "/"
        let home = { (after: String) in
            Comparison(operator: "LIKE", before: "/Users/*/", after: after, unlessBefore: "/Users/*/*/")
        }
        switch self {
        case .literal: return [.init(operator: "==", before: "", after: "")]
        case .subpath: return [.init(operator: "==", before: "", after: ""),
                               .init(operator: "BEGINSWITH", before: "", after: "/")]
        case .prefix: return [.init(operator: "BEGINSWITH", before: "", after: "")]
        case .suffix: return [.init(operator: "ENDSWITH", before: "", after: "")]
        case .contains: return [.init(operator: "CONTAINS", before: "", after: "")]
        case .like: return [.init(operator: "LIKE", before: "", after: "")]
        case .home: return [home(""), .init(operator: "==", before: root, after: "")]
        case .homeSubpath: return [home(""), home("/*"), .init(operator: "==", before: root, after: ""),
                                   .init(operator: "BEGINSWITH", before: root, after: "/")]
        case .homePrefix: return [home("*"), .init(operator: "BEGINSWITH", before: root, after: "")]
        }
    }

    /// Does it only make sense compared with a path? A collection with such an entry can't be used on a field that
    /// isn't one (``IndicatorCollection/isPath(_:)``).
    var matchesPaths: Bool {
        [.subpath, .prefix, .home, .homeSubpath, .homePrefix].contains(self)
    }

    /// The most UTF-8 bytes its comparisons add to an entry's value, in either pattern: `/private/var/root/` and a
    /// slash for `home_subpath`.
    var addedBytes: Int {
        comparisons.map { max($0.before.utf8.count, $0.unlessBefore?.utf8.count ?? 0) + $0.after.utf8.count }.max() ?? 0
    }
}


// MARK: - Expanding one use
extension IndicatorCollection {
    /// What `[ANY ]<key path> IN $name` becomes, as the indicators repository's `collection.py` writes it. An entry
    /// listed again, its kind and its value's bytes the same (``Entry/identity``), is left out. The collection's
    /// literals join into one `IN` set, or one `==` when there's only one. Every other entry is its own
    /// comparisons. More than one comparison is an `OR` group in parentheses, unless `flat`. A case-insensitive
    /// collection compares each entry with `[c]`, its literals each with `==[c]`. A home kind's `LIKE` comes with its
    /// `AND NOT LIKE` one folder deeper, in parentheses. Each constant is written as
    /// ``IndicatorValue/literal(_:)`` writes a string, so a quote or a backslash in a value stays inside it.
    ///
    /// - Parameters:
    ///   - keyPath: The field compared with it, as the predicate writes it.
    ///   - any: Does `ANY` come before the key path, for a field that's an array of strings?
    ///   - flat: Leave the parentheses off, for a use among alternatives already joined by `OR`?
    /// - Returns: The comparisons.
    /// - Throws: ``IndicatorCollections/UseProblem`` when it has no entries, or has an entry that matches paths when
    ///   the field isn't a path.
    func expansion(of keyPath: String, any: Bool, flat: Bool) throws(IndicatorCollections.UseProblem) -> String {
        var seen: Set<Entry.Identity> = []
        let unique = entries.filter { seen.insert($0.identity).inserted }
        guard !unique.isEmpty else { throw .empty(name) }
        if !Self.isPath(keyPath) {
            let kinds = Set(unique.lazy.map(\.kind).filter(\.matchesPaths).map(\.rawValue)).sorted()
            guard kinds.isEmpty else { throw .pathKinds(name, kinds: kinds, keyPath: keyPath) }
        }
        let option = caseInsensitive ? "[c]" : ""
        let field = (any ? "ANY " : "") + keyPath
        let literals = unique.filter { $0.kind == .literal }.map { IndicatorValue.literal($0.value[...]) }
        var terms: [String] = []
        var joined = false
        for entry in unique {
            guard entry.kind == .literal else {
                terms += entry.kind.comparisons.map { comparison in
                    let compared = "\(field) \(comparison.operator)\(option) "
                    let value = comparison.before + entry.value + comparison.after
                    let term = compared + IndicatorValue.literal(value[...])
                    guard let deeper = comparison.unlessBefore else { return term }
                    let unless = IndicatorValue.literal((deeper + entry.value + comparison.after)[...])
                    return "(\(term) AND NOT \(compared)\(unless))"
                }
                continue
            }
            guard !joined else { continue }
            joined = true
            terms += option.isEmpty && literals.count > 1 ? ["\(field) IN {\(literals.joined(separator: ", "))}"]
                : literals.map { "\(field) ==\(option) \($0)" }
        }
        let alternatives = terms.joined(separator: " OR ")
        return flat || terms.count == 1 ? alternatives : "(\(alternatives))"
    }

    /// Does a field hold a file's path, or a list of them? Its last key is `path` or ends with `_path`, or it's the
    /// paths of a process's ancestors (`lineage.paths`, `launched_by.paths`). It's decided by name alone, as the
    /// indicators repository decides it.
    ///
    /// - Parameter keyPath: A key path, as a predicate writes it, `#` included.
    /// - Returns: Whether entries that match paths can be compared with it.
    static func isPath(_ keyPath: String) -> Bool {
        let keys = keyPath.split(separator: ".", omittingEmptySubsequences: false)
            .map { $0.hasPrefix("#") ? $0.dropFirst() : $0 }
        let last = keys.last ?? ""
        return last == "path" || last.hasSuffix("_path")
            || ["lineage.paths", "launched_by.paths"].contains(keys.joined(separator: "."))
    }
}
