//
//  IndicatorCollection+Validation.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - Limits
public extension IndicatorCollection {
    /// What a collection may be. The indicators repository's schema is looser, and the engine replay in its checks
    /// catches what Mac Monitor refuses. A use's expansion must still pass a predicate's own limits, which are what
    /// bound a collection in practice.
    enum Limits {
        /// What a name looks like, as the indicators repository's collections are named.
        public static let name = #"^[a-z][a-z0-9_]*$"#
        /// The most characters in a name.
        public static let nameLength = 64
        /// The most UTF-8 bytes in a description: 2 KiB, as an indicator's.
        public static let descriptionBytes = Indicator.Limits.descriptionBytes
        /// How many entries it has.
        public static let entries = 1...1_000
        /// The most UTF-8 bytes in any constant an entry expands to, the Security Extension's limit on one. An entry's
        /// own limit is less by what its kind adds (``IndicatorCollection/Entry/maxValueBytes``).
        public static let constantBytes = IndicatorCompiler.maxConstantBytes
    }

    /// Why it can't be used, or `nil` when it can: a name that isn't a lowercase letter, then lowercase letters, digits
    /// and underscores, a description past ``Limits``, too few or too many entries, an entry whose value can't be used
    /// (``Entry/problem``), or an entry listed twice, its kind and its value's bytes the same (``Entry/identity``).
    var problem: String? {
        if let problem = nameProblem ?? descriptionProblem ?? countProblem { return problem }
        if let problem = entries.lazy.compactMap(\.problem).first { return problem }
        var seen: Set<Entry.Identity> = []
        return entries.first { !seen.insert($0.identity).inserted }.map(Self.listedTwice)
    }

    /// Why its name can't be used, or `nil` when it can: a lowercase letter, then lowercase letters, digits and
    /// underscores, at most ``Limits/nameLength`` characters.
    var nameProblem: String? {
        guard name.range(of: Limits.name, options: .regularExpression) != nil else {
            return "The collection name '\(name)' must be a lowercase letter, then lowercase letters, digits and "
                + "underscores."
        }
        guard name.count <= Limits.nameLength else {
            return "A collection's name is \(Limits.nameLength) characters at most."
        }
        return nil
    }

    /// Why its description can't be used, or `nil` when it's within ``Limits/descriptionBytes``.
    var descriptionProblem: String? {
        guard description.utf8.count > Limits.descriptionBytes else { return nil }
        return "Its description is longer than \(Limits.descriptionBytes / 1_024) KiB."
    }

    /// Why it has too few or too many entries, or `nil` when the count is within ``Limits/entries``.
    var countProblem: String? {
        guard !Limits.entries.contains(entries.count) else { return nil }
        return "A collection has \(Self.grouped(Limits.entries.lowerBound)) to "
            + "\(Self.grouped(Limits.entries.upperBound)) entries, not \(Self.grouped(entries.count))."
    }

    /// - Parameter entry: An entry listed a second time.
    /// - Returns: The problem that names it.
    internal static func listedTwice(_ entry: Entry) -> String {
        "It lists the \(entry.kind.rawValue) entry \(entry.quoted) twice."
    }

    /// - Parameter count: A count.
    /// - Returns: It with a comma between each group of three digits, as "1,000".
    internal static func grouped(_ count: Int) -> String {
        count.formatted(.number.locale(Locale(identifier: "en_US")))
    }
}


// MARK: - Entries
public extension IndicatorCollection.Entry {
    /// The most UTF-8 bytes its value may have, so every constant it expands to stays within the Security Extension's
    /// limit: 1,024 for a literal, 1,023 for a subpath, which adds a slash, and 1,005 for a `home_subpath`, which adds
    /// `/private/var/root/` and a slash.
    var maxValueBytes: Int {
        IndicatorCollection.Limits.constantBytes - kind.addedBytes
    }

    /// Why its value can't be used, or `nil` when it can. It's never empty and has no control character, and its
    /// expanded constants fit the Security Extension (``maxValueBytes``). It also checks each kind's shape, as the
    /// indicators repository's linter does: a `like` or home value is ASCII without `?`, which the Security
    /// Extension's `LIKE` refuses, or `\`, which it reads as an escape, a home value has no `*` and doesn't start
    /// with a slash, `home` and `home_subpath` don't end with one either, and a subpath is a folder's whole path
    /// without a slash at its end.
    var problem: String? {
        guard !value.isEmpty else { return "A \(kind.rawValue) entry has no value." }
        guard !value.unicodeScalars.contains(where: { $0.properties.generalCategory == .control }) else {
            return "The \(kind.rawValue) entry \(quoted) has a control character."
        }
        guard value.utf8.count <= maxValueBytes else {
            return "A \(kind.rawValue) entry's value is \(IndicatorCollection.grouped(value.utf8.count)) bytes. It's "
                + "\(IndicatorCollection.grouped(maxValueBytes)) at most."
        }
        guard let rule = Self.rules[kind], !rule.allows(value) else { return nil }
        return "The \(kind.rawValue) entry \(quoted) must be \(rule.wording)."
    }

    /// Its value as a predicate's constant, quoted and escaped, for a problem to name it.
    internal var quoted: String {
        IndicatorValue.literal(value[...])
    }

    /// The kinds whose values have a shape of their own, what that is in words, and whether a value has it.
    private static let rules: [Kind: (wording: String, allows: @Sendable (String) -> Bool)] = {
        let relative = "a path relative to a home folder, in ASCII, without *, ?, \\ or a slash at either end"
        let inHome: @Sendable (String) -> Bool = { isPattern($0) && !$0.contains("*") && !$0.hasPrefix("/") }
        let wholeInHome: @Sendable (String) -> Bool = { inHome($0) && !$0.hasSuffix("/") }
        return [
            .like: ("ASCII without ? or \\, which the Security Extension's LIKE refuses", { isPattern($0) }),
            .home: (relative, wholeInHome),
            .homeSubpath: (relative, wholeInHome),
            .homePrefix: ("the start of a path relative to a home folder, in ASCII, without *, ?, \\ or a slash at "
                          + "its start", inHome),
            .subpath: ("a folder's whole path, without a slash at its end", { value in
                let scalars = value.unicodeScalars
                return scalars.count > 1 && scalars.first == "/" && scalars.last != "/"
            }),
        ]
    }()

    /// Can a value go in a `LIKE` pattern? It's printable ASCII that doesn't start with a space, as the indicators
    /// repository's linter requires, without `?` or `\`.
    ///
    /// - Parameter value: An entry's value.
    /// - Returns: Whether the Security Extension's `LIKE` takes it.
    private static func isPattern(_ value: String) -> Bool {
        value.range(of: #"^[\x21-\x7e][\x20-\x7e]*$"#, options: .regularExpression) != nil
            && !value.contains("?") && !value.contains("\\")
    }
}
