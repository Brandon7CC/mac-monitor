//
//  PredicateText.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 10/23/26.
//

import Foundation


// MARK: - Predicate text
/// A predicate's text, read without parsing it: its tokens, which the predicate editor colors, its boolean key paths
/// that stand alone, which `NSPredicate` can't read, and what completes the word being typed.
public enum PredicateText {
    /// One token of a predicate.
    public struct Token: Equatable {
        public enum Kind { case string, keyword, comparison, number, keyPath, variable, function }
        public let kind: Kind
        public let text: String
        public let range: NSRange
    }

    /// Each kind of token and the pattern that matches it, tried in this order, so a keyword is read before a key path.
    private static let patterns: [(kind: Token.Kind, pattern: String)] = [
        (.string, #""(?:[^"\\]|\\.)*"?|'(?:[^'\\]|\\.)*'?"#),
        (.keyword, #"\b(?:AND|OR|NOT|ANY|ALL|NONE|IN|CONTAINS|BEGINSWITH|ENDSWITH|MATCHES|LIKE|BETWEEN|TRUEPREDICATE"#
            + #"|FALSEPREDICATE|TRUE|FALSE|NIL|NULL|YES|NO)\b(?:\[[cd]+\])?"#),
        (.comparison, #"(?:==|!=|>=|<=|=|<|>)(?:\[[cd]+\])?"#),
        (.number, #"\b\d+(?:\.\d+)?\b"#),
        (.variable, #"\$[A-Za-z_]\w*(?:\.[\w@]+)*"#),
        (.keyPath, #"[A-Za-z_@][\w@]*(?:\.[\w@]+)*"#),
    ]
    /// Every pattern, each in its own group: the group that matched is the token's kind.
    private static let expression = try! NSRegularExpression(
        pattern: patterns.map { "(\($0.pattern))" }.joined(separator: "|"), options: [.caseInsensitive])
    /// The keyword pattern alone, matched over a key path: one that's a keyword right after a digit, as in `1AND`,
    /// has no word boundary before it, so the key path pattern matched it.
    private static let keyword = try! NSRegularExpression(
        pattern: patterns.first { $0.kind == .keyword }!.pattern, options: [.caseInsensitive])

    /// - Parameter text: A predicate.
    /// - Returns: Its tokens, in order.
    public static func tokens(in text: String) -> [Token] {
        let string = text as NSString
        return expression.matches(in: text, range: NSRange(location: 0, length: string.length)).map { match in
            var kind = patterns.indices.first { match.range(at: $0 + 1).location != NSNotFound }
                .map { patterns[$0].kind } ?? .keyPath
            /// A key path that's a keyword is one, such as `AND` in `1AND`.
            if kind == .keyPath,
               keyword.firstMatch(in: text, options: .anchored, range: match.range)?.range == match.range {
                kind = .keyword
            }
            /// A keyword or key path just before `(`, such as `NOT(` or `lowercase(`, is a function.
            let end = NSMaxRange(match.range)
            if [.keyword, .keyPath].contains(kind), end < string.length, string.character(at: end) == 0x28 {
                kind = .function
            }
            return Token(kind: kind, text: string.substring(with: match.range), range: match.range)
        }
    }

    /// A key path token's keys from the record: a variable's (`$e.`) without the variable.
    ///
    /// - Parameter token: A key path or variable token.
    /// - Returns: Its keys.
    public static func keys(of token: Token) -> [String] {
        let keys = token.text.components(separatedBy: ".")
        return token.kind == .variable ? Array(keys.dropFirst()) : keys
    }

    /// A token's keys as the record has them: a `SUBQUERY` variable's after its array's, `event.exec.fds.fd` for
    /// `$fd.fd` in `SUBQUERY(event.exec.fds, $fd, ...)`.
    ///
    /// - Parameters:
    ///   - token: A key path or variable token.
    ///   - text: The predicate it's in.
    /// - Returns: The keys, and how many of them lead to the array, 0 but for such a variable.
    public static func recordKeys(of token: Token, in text: String) -> (keys: [String], base: Int) {
        let own = keys(of: token)
        guard token.kind == .variable, let name = token.text.split(separator: ".").first?.dropFirst(),
              let collection = collection(of: String(name), in: (text as NSString).substring(to: token.range.location))
        else { return (own, 0) }
        let base = collection.split(separator: ".").map(String.init)
        return (base + own, base.count)
    }

    // MARK: Booleans alone
    /// The predicate with each boolean key path that stands alone compared to `YES`:
    /// `event.exec.target.is_adhoc_signed AND ...` reads `event.exec.target.is_adhoc_signed == YES AND ...`, which
    /// `NSPredicate` can parse. One stands alone between the start, `(`, `,`, `AND`, `OR` or `NOT` and the end, `)`,
    /// `,`, `AND` or `OR`.
    ///
    /// - Parameter text: A predicate.
    /// - Returns: The predicate, compared where it needs to be.
    public static func comparingBooleans(_ text: String) -> String {
        let string = text as NSString
        let tokens = tokens(in: text)
        var insertions: [Int] = []
        for (index, token) in tokens.enumerated() where [.keyPath, .variable].contains(token.kind) {
            guard RecordKeyPaths.shared.nodes[recordKeys(of: token, in: text).keys.joined(separator: ".")]?.type
                    == "boolean" else {
                continue
            }
            let previous = index > 0 ? tokens[index - 1] : nil
            let next = index + 1 < tokens.count ? tokens[index + 1] : nil
            let beforeStart = previous.map { NSMaxRange($0.range) } ?? 0
            let before = string.substring(with: NSRange(location: beforeStart,
                                                        length: token.range.location - beforeStart))
            let afterEnd = next?.range.location ?? string.length
            let after = string.substring(with: NSRange(location: NSMaxRange(token.range),
                                                       length: afterEnd - NSMaxRange(token.range)))
            let opens = previous.map { isJoiner($0, ["AND", "OR", "NOT"]) } ?? true
                || ["(", ",", "&&", "||", "!"].contains(where: before.contains)
            let closes = next.map { isJoiner($0, ["AND", "OR"]) } ?? true
                || [")", ",", "&&", "||"].contains(where: after.contains)
            if opens, closes { insertions.append(NSMaxRange(token.range)) }
        }
        let result = NSMutableString(string: text)
        for location in insertions.reversed() { result.insert(" == YES", at: location) }
        return result as String
    }

    /// - Parameters:
    ///   - token: A token.
    ///   - words: Keywords.
    /// - Returns: Is it one of them?
    private static func isJoiner(_ token: Token, _ words: [String]) -> Bool {
        token.kind == .keyword && words.contains(token.text.uppercased())
    }

    // MARK: Completion
    /// What completes the word being typed.
    public struct Completion: Equatable {
        /// One completion: the word that replaces the one typed, what it is, and what the schema says of it.
        public struct Item: Equatable {
            public enum Kind: Equatable {
                case key, related, keyword, value, collection
            }
            public let word: String
            public let kind: Kind
            /// Its JSON type for a key, such as "string", or "" for anything else.
            public let type: String
            public let summary: String?
            /// What taking it writes in place of the word typed: the word, or a shape around it
            /// (``shaped(_:typed:before:for:)``).
            public let text: String
            /// Where the cursor goes in ``text``, in UTF-16 units: its end, or inside a shape.
            public let caret: Int

            /// - Parameters:
            ///   - word: The word the list shows.
            ///   - kind: What it is.
            ///   - type: Its JSON type for a key, or "".
            ///   - summary: What the schema says of it.
            ///   - text: What taking it writes, or `nil` for the word.
            ///   - caret: Where the cursor goes in the text, or `nil` for its end.
            init(word: String, kind: Kind, type: String, summary: String?, text: String? = nil, caret: Int? = nil) {
                (self.word, self.kind, self.type, self.summary) = (word, kind, type, summary)
                self.text = text ?? word
                self.caret = caret ?? (self.text as NSString).length
            }
        }

        /// The word, which each completion replaces.
        public let range: NSRange
        /// The completions, in order.
        public let items: [Item]
        /// Each completion's word.
        public var words: [String] { items.map(\.word) }
    }

    /// The keywords completed, besides key paths and related events.
    private static let completedKeywords = [
        "AND", "OR", "NOT", "ANY", "ALL", "NONE", "IN", "CONTAINS", "CONTAINS[c]", "BEGINSWITH", "ENDSWITH", "MATCHES",
        "LIKE", "BETWEEN", "SUBQUERY", "YES", "NO", "TRUEPREDICATE", "FALSEPREDICATE",
    ]
    /// The most key paths completed by their last key alone, `is_adhoc` for `event.exec.target.is_adhoc_signed`.
    private static let byLastKeyLimit = 40

    /// What completes the word before a location: a key path's next key (`event.exec.target` for `event.exec.ta`), a
    /// keyword or related events, a key path by its last key (`is_adhoc`), a `SUBQUERY` variable's key (`$fd.type`
    /// in `SUBQUERY(event.exec.fds, $fd, ...)`), a collection's name after `IN` (``collectionCompletions(in:at:of:)``),
    /// or inside quotes a value the schema lists, such as an event type's name. An array of objects and `SUBQUERY`
    /// write the `SUBQUERY` shape, and a key inside one writes `ANY` before it (``shaped(_:typed:before:for:)``).
    ///
    /// - Parameters:
    ///   - text: A predicate.
    ///   - location: Where the word ends, the cursor.
    ///   - audience: What the predicate is for: an indicator's also completes a process's ancestors
    ///     (``LineageField``), which the window's search and `macmonitor` refuse.
    ///   - collections: The collections whose names complete after `IN`: the Mac's for an indicator's predicate,
    ///     and none for a search's, which can't name one.
    /// - Returns: The word and its completions, or `nil` if there's no word or nothing completes it.
    public static func completions(in text: String, at location: Int, for audience: PredicateAudience = .search,
                                   collections: IndicatorCollections = IndicatorCollections()) -> Completion? {
        let string = text as NSString
        guard location <= string.length else { return nil }
        if let named = collectionCompletions(in: text, at: location, of: collections) { return named }
        if let quoted = tokens(in: text).first(where: { isInside($0, location) }) {
            let range = NSRange(location: quoted.range.location + 1, length: location - quoted.range.location - 1)
            let fragment = string.substring(with: range).lowercased()
            let values = Set(RecordKeyPaths.shared.nodes.values.flatMap(\.values))
                .filter { $0.lowercased().hasPrefix(fragment) && $0.lowercased() != fragment }.sorted()
                .map { Completion.Item(word: $0, kind: .value, type: "", summary: nil) }
            return values.isEmpty ? nil : Completion(range: range, items: values)
        }
        var start = location
        let word = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "_@.$"))
        while start > 0, let scalar = Unicode.Scalar(string.character(at: start - 1)), word.contains(scalar) {
            start -= 1
        }
        let range = NSRange(location: start, length: location - start)
        let typed = string.substring(with: range)
        guard !typed.isEmpty else { return nil }
        var words: [String]
        var variable = "", base = ""
        if typed.hasPrefix("$") {
            guard let dot = typed.firstIndex(of: ".") else { return nil }
            variable = String(typed[...dot])
            let before = string.substring(to: start)
            base = collection(of: String(variable.dropFirst().dropLast()), in: before).map { $0 + "." } ?? ""
            words = pathCompletions(base + typed[typed.index(after: dot)...], keywords: false, lineage: false)
                .map { variable + $0.dropFirst(base.count) }
        } else {
            words = pathCompletions(typed, keywords: true, lineage: audience.readsLineage)
        }
        words.removeAll { $0 == typed }
        var items = words.map { item(for: $0, variable: variable, base: base) }
        if variable.isEmpty { items = shaped(items, typed: typed, before: string.substring(to: start), for: audience) }
        return items.isEmpty ? nil : Completion(range: range, items: items)
    }

    /// The array of objects the last `SUBQUERY` before the cursor goes through with a variable.
    ///
    /// - Parameters:
    ///   - variable: The variable's name, `fd` for `$fd`.
    ///   - text: The predicate before the cursor.
    /// - Returns: The array's key path, as `event.exec.fds` in `SUBQUERY(event.exec.fds, $fd, ...)`, or `nil` when
    ///   that's not an array of objects, as for related events.
    static func collection(of variable: String, in text: String) -> String? {
        /// The keyword in any case, as `NSPredicate` reads it, and the variable as written, as it binds it.
        let pattern = #"(?i:SUBQUERY)\s*\(\s*([\w.]+)\s*,\s*\$"# + NSRegularExpression.escapedPattern(for: variable)
            + #"(?![\w])"#
        /// The text with each string's characters blanked, so a `SUBQUERY(` in a constant isn't read as one.
        let masked = NSMutableString(string: text)
        for token in tokens(in: text) where token.kind == .string {
            masked.replaceCharacters(in: token.range, with: String(repeating: " ", count: token.range.length))
        }
        guard let expression = try? NSRegularExpression(pattern: pattern),
              let match = expression.matches(in: masked as String, range: NSRange(location: 0, length: masked.length))
                .last else { return nil }
        let path = masked.substring(with: match.range(at: 1))
        return RecordKeyPaths.shared.isCollection(path) ? path : nil
    }

    /// - Parameters:
    ///   - word: A completion.
    ///   - variable: `$e.` before a related event's key path, or "".
    ///   - base: The array of objects, and a dot, whose keys a `SUBQUERY` variable's are, or "".
    /// - Returns: It with its kind, and for a key its type and what the schema says of it.
    private static func item(for word: String, variable: String, base: String = "") -> Completion.Item {
        if variable.isEmpty, let relation = PredicateRelation(rawValue: word) {
            return Completion.Item(word: word, kind: .related, type: "related", summary: relation.summary)
        }
        if variable.isEmpty, completedKeywords.contains(word) {
            return Completion.Item(word: word, kind: .keyword, type: "", summary: nil)
        }
        let path = base + word.dropFirst(variable.count)
        if let node = RecordKeyPaths.shared.nodes[path] {
            return Completion.Item(word: word, kind: .key, type: node.type, summary: node.summary)
        }
        let ancestor = variable.isEmpty ? LineageField.completion(of: path.split(separator: ".").map(String.init)) : nil
        return Completion.Item(word: word, kind: .key, type: ancestor?.type ?? "", summary: ancestor?.summary)
    }

    /// - Parameters:
    ///   - token: A token.
    ///   - location: The cursor.
    /// - Returns: Is the cursor inside a string token, after its quote and before any closing one?
    private static func isInside(_ token: Token, _ location: Int) -> Bool {
        guard token.kind == .string, location > token.range.location else { return false }
        let closed = token.text.count > 1 && token.text.last == token.text.first
        return location < NSMaxRange(token.range) || (location == NSMaxRange(token.range) && !closed)
    }

    /// - Parameters:
    ///   - typed: A key path being typed, without a variable.
    ///   - keywords: Complete keywords and related events too?
    ///   - lineage: Complete a process's ancestors too (``LineageField``)?
    /// - Returns: Its completions.
    private static func pathCompletions(_ typed: String, keywords: Bool, lineage: Bool) -> [String] {
        let keyPaths = RecordKeyPaths.shared
        let lowered = typed.lowercased()
        if let dot = typed.lastIndex(of: ".") {
            let parent = String(typed[..<dot]), fragment = typed[typed.index(after: dot)...].lowercased()
            let ancestors = lineage ? LineageField.children(of: parent.split(separator: ".").map(String.init)) : []
            return ((keyPaths.nodes[parent]?.children ?? []) + ancestors)
                .filter { $0.lowercased().hasPrefix(fragment) }.map { parent + "." + $0 }
        }
        var words = (keyPaths.nodes[""]?.children ?? []).filter { $0.lowercased().hasPrefix(lowered) }
        if lineage { words += LineageField.children(of: []).filter { $0.hasPrefix(lowered) } }
        if keywords {
            words += (completedKeywords + PredicateRelation.allCases.map(\.rawValue))
                .filter { $0.lowercased().hasPrefix(lowered) }
        }
        if typed.count >= 3 {
            words += keyPaths.paths.lazy.filter { path in
                path.contains(".") && (path.split(separator: ".").last ?? "").lowercased().hasPrefix(lowered)
            }.prefix(byLastKeyLimit)
            if lineage {
                words += LineageField.all.lazy.map(\.path).filter { path in
                    (path.split(separator: ".").last ?? "").hasPrefix(lowered)
                }
            }
        }
        return words
    }
}


// MARK: - Quotes
public extension PredicateText {
    /// Walk a predicate's text outside its quoted strings: between `"`, `'` or backticks, a backslash in one escaping
    /// the character after it.
    ///
    /// - Parameters:
    ///   - text: A predicate.
    ///   - body: Given each byte outside a string.
    /// - Returns: The quote the text ends inside, or `nil` when every string is closed.
    @discardableResult
    static func forEachUnquotedByte(in text: String, _ body: (UInt8) -> Void) -> UInt8? {
        var quote: UInt8?
        var escaped = false
        for byte in text.utf8 {
            if let open = quote {
                if escaped {
                    escaped = false
                } else if byte == UInt8(ascii: "\\") {
                    escaped = true
                } else if byte == open {
                    quote = nil
                }
            } else {
                switch byte {
                case UInt8(ascii: "\""), UInt8(ascii: "'"), UInt8(ascii: "`"): quote = byte
                default: body(byte)
                }
            }
        }
        return quote
    }

    /// Does a predicate end inside a quoted string? `NSPredicate`'s scanner ends the whole process on some such text,
    /// as `a == "x\` or an unclosed backtick, rather than raise, so it's refused before anything parses it. The
    /// scanner also stops at a NUL, so `a == "x\<NUL>"` ends inside a string there although it looks closed: text
    /// with a NUL counts as open.
    ///
    /// - Parameter text: A predicate.
    /// - Returns: Whether a string is still open at its end, or where the scanner stops reading.
    static func endsInsideQuote(_ text: String) -> Bool {
        text.utf8.contains(0) || forEachUnquotedByte(in: text) { _ in } != nil
    }
}
