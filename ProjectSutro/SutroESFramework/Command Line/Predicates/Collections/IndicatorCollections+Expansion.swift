//
//  IndicatorCollections+Expansion.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - Expanding a predicate
public extension IndicatorCollections {
    /// Why a predicate's use of a collection can't be expanded.
    indirect enum UseProblem: Error, Hashable, CustomStringConvertible {
        /// A `$name` that's no collection's, nor a variable of the predicate's `SUBQUERY`s.
        case unknown(String)
        /// A collection's `$name` anywhere but right after `IN`.
        case outsideIn(String)
        /// `in $name`, which isn't read as a use.
        case lowercaseIn(String)
        /// `IN[c] $name`. A collection says itself whether it minds case.
        case optionsOnIn(String)
        /// A word other than an uppercase `ANY` before a use's key path, such as `SOME`.
        case modifier(String, name: String)
        /// `IN $name` after something that isn't a key path.
        case noKeyPath(String)
        /// `IN $v`, where `$v` is a variable of the predicate's `SUBQUERY`s.
        case subqueryVariable(String)
        /// A collection with entries that match paths, used on a field that isn't a path.
        case pathKinds(String, kinds: [String], keyPath: String)
        /// A collection with no entries.
        case empty(String)
        /// The expanded predicate is longer than a predicate may be, in UTF-16 units as its parse counts them.
        case tooLong
        /// A problem in a sequence's step, by the step's name.
        case inStep(String, UseProblem)

        /// The reason, as Settings and `macmonitor indicators` show it. It never quotes the expanded text.
        public var description: String {
            switch self {
            case .unknown(let name):
                "There's no collection named $\(name)."
            case .outsideIn(let name):
                "$\(name) is a collection, used only after IN, as in target_path IN $\(name)."
            case .lowercaseIn(let name):
                "Write IN in capitals before $\(name), as in target_path IN $\(name)."
            case .optionsOnIn(let name):
                "IN $\(name) takes no [c] or [d]. A collection that ignores case says so itself."
            case .modifier(let word, let name):
                "Only ANY, in capitals, can come before a key path IN $\(name), not \(word)."
            case .noKeyPath(let name):
                "IN $\(name) needs a key path before it, as in target_path IN $\(name)."
            case .subqueryVariable(let name):
                "$\(name) is a SUBQUERY's variable here, so IN $\(name) can't name a collection. Give the variable "
                    + "another name."
            case .pathKinds(let name, let kinds, let keyPath):
                "$\(name) has \(kinds.joined(separator: ", ")) entries, which match paths, but \(keyPath) isn't a path."
            case .empty(let name):
                "The collection $\(name) has no entries."
            case .tooLong:
                "It expands to more than \(IndicatorCollection.grouped(StreamFilter.Predicate.maxLength)) characters."
            case .inStep(let step, let problem):
                "The step \(step): \(problem.description)"
            }
        }
    }

    /// The predicate with each use of a collection replaced by its comparisons, as the indicators repository's build
    /// expands them (``IndicatorCollection/expansion(of:any:flat:)``). A use is `[ANY ]<key path> IN $name`: an
    /// optional uppercase `ANY`, a field, an array's `.@count` or a `SUBQUERY` variable's key, then `IN` in capitals.
    /// Only the uses change. The text around them is kept byte for byte, and a predicate with no use comes back as it
    /// is. A use's comparisons go without parentheses only where every connective beside it is `OR` (or `||`, in any
    /// case) and no `NOT` or `!` comes right before it. A `SUBQUERY` variable hides a collection of its name in its own
    /// predicate.
    ///
    /// - Parameter predicate: A predicate, as an indicator holds it.
    /// - Returns: The predicate the Security Extension and Mac Monitor's matching read.
    /// - Throws: ``UseProblem`` for a `$name` that names no collection or is used the wrong way, a collection that
    ///   can't be compared with its field, or an expansion longer than a predicate may be.
    func expanded(_ predicate: String) throws(UseProblem) -> String {
        guard let expanded = try expandedUses(in: predicate) else { return predicate }
        guard expanded.utf16.count <= StreamFilter.Predicate.maxLength else { throw .tooLong }
        return expanded
    }

    /// The predicate with each use of a collection replaced, however long that makes it, as ``expanded(_:)`` makes
    /// it before checking its length: what the collection sheet measures each indicator that uses one by.
    ///
    /// - Parameter predicate: A predicate, as an indicator holds it.
    /// - Returns: The expanded predicate, or `nil` when it uses no collection.
    /// - Throws: ``UseProblem`` for a `$name` that names no collection or is used the wrong way, or a collection that
    ///   can't be compared with its field.
    internal func expandedUses(in predicate: String) throws(UseProblem) -> String? {
        guard predicate.utf8.contains(UInt8(ascii: "$")) else { return nil }
        let uses = try UseScan(predicate).uses(of: self)
        guard !uses.isEmpty else { return nil }
        let text = NSMutableString(string: predicate)
        for use in uses.reversed() { text.replaceCharacters(in: use.range, with: use.replacement) }
        return text as String
    }

    /// The collections a predicate names, for "Used by" and `show`: each `$name` outside its strings that isn't a
    /// variable of its `SUBQUERY`s, whether or not it's used the right way, once each, in the order they first appear.
    ///
    /// - Parameter predicate: A predicate.
    /// - Returns: The names, without `$`.
    static func names(in predicate: String) -> [String] {
        guard predicate.utf8.contains(UInt8(ascii: "$")) else { return [] }
        var seen: Set<String> = []
        return UseScan(predicate).references.map(\.name).filter { seen.insert($0).inserted }
    }
}


// MARK: - Finding uses
extension IndicatorCollections {
    /// A predicate's `$name`s and its uses of collections, read from its tokens (``PredicateText/tokens(in:)``) without
    /// parsing it.
    struct UseScan {
        /// One use, `[ANY ]<key path> IN $name`: where it is in the predicate, and the comparisons that replace it.
        struct Use {
            let range: NSRange
            let replacement: String
        }

        /// The predicate.
        private let text: NSString
        /// Its tokens.
        private let tokens: [PredicateText.Token]
        /// Its UTF-16 units, with what's inside each string constant replaced by `x`, so nothing in a string is read.
        private let masked: [UInt16]
        /// How deep in parentheses and braces each unit is.
        private let depths: [Int]
        /// The variables its `SUBQUERY`s name, `fd` for `$fd`.
        let variables: Set<String>

        /// The predicate's tokens, its text with its strings masked, and its `SUBQUERY` variables.
        ///
        /// - Parameter predicate: A predicate.
        init(_ predicate: String) {
            text = predicate as NSString
            tokens = PredicateText.tokens(in: predicate)
            var units = Array(predicate.utf16)
            for token in tokens where token.kind == .string {
                let closed = token.text.count > 1 && token.text.last == token.text.first
                let inside = token.range.location + 1..<NSMaxRange(token.range) - (closed ? 1 : 0)
                units.replaceSubrange(inside, with: repeatElement(UInt16(ascii: "x"), count: inside.count))
            }
            masked = units
            var depth = 0
            depths = units.map { unit in
                defer { depth += Self.opens.contains(unit) ? 1 : Self.closes.contains(unit) ? -1 : 0 }
                return depth
            }
            variables = Self.variables(in: String(decoding: units, as: UTF16.self) as NSString, depths: depths)
        }

        /// Each `$name` outside a string that isn't a `SUBQUERY` variable, by its token's index, in order.
        var references: [(index: Int, name: String)] {
            tokens.indices.compactMap { index in
                guard tokens[index].kind == .variable else { return nil }
                let name = Self.name(of: tokens[index])
                return variables.contains(name) ? nil : (index, name)
            }
        }

        /// Find every use and its comparisons, refusing at the first `$name` that can't be expanded.
        ///
        /// - Parameter collections: The collections the names are looked up in.
        /// - Returns: The uses, in order.
        /// - Throws: ``UseProblem`` for the first `$name`, from the start, that's used the wrong way or names no
        ///   collection, or whose collection can't be compared with its field.
        func uses(of collections: IndicatorCollections) throws(UseProblem) -> [Use] {
            var uses: [Use] = []
            for (index, token) in tokens.enumerated() where token.kind == .variable {
                let name = Self.name(of: token)
                let keyword = token.text == "$" + name ? self.keyword(before: index) : nil
                let afterIn = keyword.map { $0.text.prefix { $0 != "[" }.uppercased() == "IN" } ?? false
                if variables.contains(name) {
                    if afterIn { throw .subqueryVariable(name) }
                    continue
                }
                guard let collection = collections[name] else { throw .unknown(name) }
                guard afterIn, let keyword else { throw .outsideIn(name) }
                guard keyword.text == "IN" else {
                    throw keyword.text.uppercased() == "IN" ? .lowercaseIn(name) : .optionsOnIn(name)
                }
                uses.append(try use(of: collection, after: keyword, ending: NSMaxRange(token.range), in: collections))
            }
            return uses
        }

        /// The use that ends with a collection's `$name`: its key path before `IN`, and `ANY` before that. A key path
        /// that starts with `$` is a variable of the predicate's `SUBQUERY`s and its keys. Any other `$name` there,
        /// as the first collection's in `x IN $a IN $b`, isn't a key path.
        ///
        /// - Parameters:
        ///   - collection: The collection.
        ///   - keyword: The `IN` before its `$name`.
        ///   - end: Where its `$name` ends.
        ///   - collections: The collections the names are looked up in.
        /// - Returns: The use.
        /// - Throws: ``UseProblem`` when no key path comes before `IN`, a collection's `$name` does, a word other than
        ///   `ANY` comes before the key path, the collection can't be compared with it, or the comparisons are
        ///   already too long.
        private func use(of collection: IndicatorCollection, after keyword: PredicateText.Token, ending end: Int,
                         in collections: IndicatorCollections) throws(UseProblem) -> Use {
            let pathEnd = blanks(before: keyword.range.location)
            var start = pathEnd
            while start > 0, Self.isKeyPathUnit(masked[start - 1]) { start -= 1 }
            let keyPath = text.substring(with: NSRange(location: start, length: pathEnd - start))
            guard keyPath.range(of: Self.keyPath, options: .regularExpression) != nil,
                  !ValuePredicate.reservedWords.contains(keyPath.uppercased()) else {
                throw .noKeyPath(collection.name)
            }
            if keyPath.hasPrefix("$") {
                let name = String(keyPath.dropFirst().prefix { $0 != "." })
                guard variables.contains(name) else {
                    throw collections[name] != nil ? .outsideIn(name) : .noKeyPath(collection.name)
                }
            }
            var any = false
            if let word = word(endingAt: blanks(before: start)) {
                if word.text == "ANY" {
                    (any, start) = (true, word.start)
                } else if Self.modifiers.contains(word.text.uppercased()) {
                    throw .modifier(word.text, name: collection.name)
                }
            }
            let replacement = try collection.expansion(of: keyPath, any: any, flat: isFlat(start, end))
            guard replacement.utf16.count <= StreamFilter.Predicate.maxLength else { throw .tooLong }
            return Use(range: NSRange(location: start, length: end - start), replacement: replacement)
        }

        /// Can a use's comparisons join the list it's in without parentheses? Only when no `NOT` or `!` comes right
        /// before it, and every connective of the list, the text from the parenthesis or brace that opens around it
        /// to the one that closes, is `OR` or `||`. An `AND` or `&&` there, in any case, binds tighter than the
        /// comparisons' `OR`.
        ///
        /// - Parameters:
        ///   - start: Where the use starts, at `ANY` or its key path.
        ///   - end: Where it ends.
        /// - Returns: Whether parentheses can be left off.
        private func isFlat(_ start: Int, _ end: Int) -> Bool {
            let before = blanks(before: start)
            if before > 0, masked[before - 1] == UInt16(ascii: "!") { return false }
            if word(endingAt: before)?.text.uppercased() == "NOT" { return false }
            let level = depths[start]
            let left = (0..<start).last { Self.opens.contains(masked[$0]) && depths[$0] == level - 1 }
                .map { $0 + 1 } ?? 0
            let right = (end..<masked.count).first { Self.closes.contains(masked[$0]) && depths[$0] == level }
                ?? masked.count
            let ampersand = UInt16(ascii: "&")
            if (left..<max(left, right - 1)).contains(where: {
                depths[$0] == level && masked[$0] == ampersand && masked[$0 + 1] == ampersand
            }) {
                return false
            }
            return !tokens.contains { token in
                [.keyword, .function].contains(token.kind) && token.text.uppercased() == "AND"
                    && token.range.location >= left && NSMaxRange(token.range) <= right
                    && depths[token.range.location] == level
            }
        }

        /// - Parameter index: A token's index.
        /// - Returns: The token before it, when that's a keyword with only blanks between them.
        private func keyword(before index: Int) -> PredicateText.Token? {
            guard index > 0, tokens[index - 1].kind == .keyword,
                  blanks(before: tokens[index].range.location) <= NSMaxRange(tokens[index - 1].range) else {
                return nil
            }
            return tokens[index - 1]
        }

        /// - Parameter location: A place in the predicate.
        /// - Returns: Where the blanks just before it start, or the place itself when there are none.
        private func blanks(before location: Int) -> Int {
            var start = location
            while start > 0, Self.isBlank(masked[start - 1]) { start -= 1 }
            return start
        }

        /// - Parameter end: A place in the predicate.
        /// - Returns: The word of ASCII letters that ends there, and where it starts, or `nil` when there's none or
        ///   it's the end of a key path.
        private func word(endingAt end: Int) -> (text: String, start: Int)? {
            var start = end
            while start > 0, Self.isLetter(masked[start - 1]) { start -= 1 }
            guard start < end, start == 0 || !Self.isKeyPathUnit(masked[start - 1]) else { return nil }
            return (text.substring(with: NSRange(location: start, length: end - start)), start)
        }

        /// - Parameter token: A variable's token, such as `$fd.type`.
        /// - Returns: Its name, `fd`.
        private static func name(of token: PredicateText.Token) -> String {
            String(token.text.dropFirst().prefix { $0 != "." })
        }

        /// The variables a predicate's `SUBQUERY`s name: each one's after the first comma at its own depth, so
        /// however its collection is written, a nested `SUBQUERY` or a `FUNCTION` with commas of its own included.
        ///
        /// - Parameters:
        ///   - text: The predicate, its strings masked.
        ///   - depths: How deep in parentheses and braces each of its UTF-16 units is.
        /// - Returns: The variables' names, `fd` for `$fd`.
        private static func variables(in text: NSString, depths: [Int]) -> Set<String> {
            let comma = UInt16(ascii: ",")
            return Set(subquery.matches(in: text as String, range: NSRange(location: 0, length: text.length))
                .compactMap { match -> String? in
                    let open = NSMaxRange(match.range) - 1, level = depths[open] + 1
                    guard let end = (open + 1..<text.length).prefix(while: { depths[$0] >= level })
                        .first(where: { depths[$0] == level && text.character(at: $0) == comma }),
                          let name = variable.firstMatch(in: text as String, options: .anchored,
                                                         range: NSRange(location: end + 1,
                                                                        length: text.length - end - 1))
                    else { return nil }
                    return text.substring(with: name.range(at: 1))
                })
        }

        /// A `SUBQUERY` keyword, in any case, as `NSPredicate` reads it, and the parenthesis its arguments open with.
        private static let subquery = try! NSRegularExpression(pattern: #"\b(?i:SUBQUERY)\s*\("#)
        /// A `SUBQUERY`'s variable, after the comma that ends its collection.
        private static let variable = try! NSRegularExpression(pattern: #"\s*\$([A-Za-z_]\w*)"#)
        /// What a use's key path looks like: a field whose keys may be escaped with `#`, or a `SUBQUERY` variable
        /// and its keys, then `.@count` or not.
        private static let keyPath =
            #"^(?:\$[A-Za-z_][A-Za-z0-9_]*|#?[A-Za-z_][A-Za-z0-9_]*)(?:\.#?[A-Za-z_][A-Za-z0-9_]*)*(?:\.@count)?$"#
        /// The words that can come before a key path to compare an array's values. Only an uppercase `ANY` can come
        /// before a use.
        private static let modifiers: Set<String> = ["ANY", "SOME", "ALL", "NONE"]
        /// What opens and closes a list.
        private static let opens: Set<UInt16> = [UInt16(ascii: "("), UInt16(ascii: "{")]
        private static let closes: Set<UInt16> = [UInt16(ascii: ")"), UInt16(ascii: "}")]

        /// - Parameter unit: A UTF-16 unit.
        /// - Returns: Is it a space, a tab or a line break?
        private static func isBlank(_ unit: UInt16) -> Bool {
            Unicode.Scalar(unit).map(CharacterSet.whitespacesAndNewlines.contains) ?? false
        }

        /// - Parameter unit: A UTF-16 unit.
        /// - Returns: Can it be part of a key path: an ASCII letter or digit, `_`, `@`, `#`, `.` or `$`?
        private static func isKeyPathUnit(_ unit: UInt16) -> Bool {
            isLetter(unit) || (0x30...0x39).contains(unit) || "_@#.$".utf16.contains(unit)
        }

        /// - Parameter unit: A UTF-16 unit.
        /// - Returns: Is it an ASCII letter?
        private static func isLetter(_ unit: UInt16) -> Bool {
            (0x41...0x5A).contains(unit) || (0x61...0x7A).contains(unit)
        }
    }
}


// MARK: - ASCII units
private extension UInt16 {
    /// - Parameter scalar: An ASCII character.
    init(ascii scalar: Unicode.Scalar) {
        self.init(scalar.value)
    }
}
