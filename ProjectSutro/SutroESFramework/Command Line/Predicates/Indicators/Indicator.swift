//
//  Indicator.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 10/25/26.
//

import Foundation


// MARK: - Indicators
/// What's worth a look among an event's related events: a predicate on each event's record, with what Event Facts
/// calls it. Correlation shows the indicators among the events of the process an exec created, Groups among a group's
/// execs. The tables mark each event an indicator that's on matches, as its ``tableMarks`` say. Mac Monitor ships
/// ``defaults``, and people add their own in Settings > Indicators. The tables also draw ``builtInMarks``, which aren't
/// listed there.
public struct Indicator: Codable, Identifiable, Hashable {
    /// How the event tables mark the events it matches: any of its dot in the row, its symbol in the row, and the
    /// event's label in its color, each chosen on its own. None leaves its events unmarked, and Any indicator, under
    /// the Filters button, leaves them out too.
    public struct TableMarks: OptionSet, Hashable, Sendable {
        public let rawValue: UInt8

        public init(rawValue: UInt8) {
            self.rawValue = rawValue
        }

        /// Its color's dot in the row.
        public static let dot = TableMarks(rawValue: 1 << 0)
        /// Its symbol in the row.
        public static let symbol = TableMarks(rawValue: 1 << 1)
        /// The event's label in its color, so its events stand out.
        public static let label = TableMarks(rawValue: 1 << 2)

        /// Each mark, as Settings > Indicators lists them, with the name it's saved by and its title there.
        public static let each: [(mark: TableMarks, name: String, title: String)] = [
            (.dot, "dot", "Dot"), (.symbol, "symbol", "Symbol"), (.label, "label", "Label color"),
        ]

        /// - Parameter names: The marks' names, as they're saved. One this build doesn't know is left out.
        public init(names: [String]) {
            self = Self.each.reduce(into: []) { marks, each in
                if names.contains(each.name) { marks.insert(each.mark) }
            }
        }

        /// The marks one choice made before they were chosen apart: `label`, `symbol`, `dot` or `off`. A label marked
        /// the row with the symbol and the dot too, and a symbol with the dot.
        ///
        /// - Parameter legacy: The choice's name.
        /// - Returns: The marks, or `nil` for a name that was never a choice.
        public init?(legacy: String) {
            switch legacy {
            case "label": self = [.dot, .symbol, .label]
            case "symbol": self = [.dot, .symbol]
            case "dot": self = .dot
            case "off": self = []
            default: return nil
            }
        }

        /// The marks' names, as they're saved, in ``each``'s order.
        public var names: [String] {
            Self.each.filter { contains($0.mark) }.map(\.name)
        }

        /// The marks' titles, as in "Dot, Symbol", or "Not marked" for none.
        public var title: String {
            isEmpty ? "Not marked" : Self.each.filter { contains($0.mark) }.map(\.title).joined(separator: ", ")
        }
    }

    /// An indicator's color, by name, for its card, its rows' dots and its symbol.
    public enum Color: String, Codable, CaseIterable {
        case red, orange, yellow, green, teal, blue, indigo, purple, pink, gray, black, primary
    }

    public var id: UUID
    /// What its card is called, such as "Reflective loading".
    public var name: String
    /// What it finds and why that's worth a look, for its row's help and Event Facts' Indicators popover.
    public var description: String
    /// Its SF Symbol, drawn in ``color``.
    public var symbol: String
    public var color: Color
    /// What it matches: a predicate on one event, a sequence of events, or a threshold.
    public var rule: Rule
    /// How the event tables mark its events.
    public var tableMarks: TableMarks
    public var isEnabled: Bool
    /// The ATT&CK tactic it's for, or `nil` for none. Settings > Indicators groups indicators by it.
    public var tactic: Tactic?
    /// The ATT&CK technique it finds, such as `T1543.001`, or `nil` for none.
    public var technique: String?
    /// How closely a match is worth looking at. It's part of the indicator, so Mac-wide, and every record that lists
    /// the indicator has it.
    public var severity: IndicatorSeverity
    /// Which version of it this is, for one an indicator pack ships: it goes up whenever anything Mac Monitor shows or
    /// runs changes. `nil` for one someone wrote.
    public var revision: Int?
    /// The oldest Mac Monitor that can run it, for one an indicator pack ships, or `nil` for any. A newer one is kept
    /// but not run (``isSupported``).
    public var minEngine: ReleaseVersion?
    /// For an entry a pack ships with its collections named, the pack's expanded predicate, the one Mac Monitor 3.3
    /// and earlier run. ``rule`` is then the one that names the collections, or this same rule when a collection of
    /// this Mac's has one of their names (``IndicatorPack``). Either way it's one rule, so an indicator nobody edited
    /// is never read as changed (``hasSameRule(as:)``). `nil` for every other indicator, and never saved, sent or
    /// exported.
    public var expandedRule: Rule?

    /// Does its symbol mark its events in the event tables? Setting it changes only the symbol, as builds before
    /// ``tableMarks`` saved it.
    public var showsInTables: Bool {
        get { tableMarks.contains(.symbol) }
        set { if newValue { tableMarks.insert(.symbol) } else { tableMarks.remove(.symbol) } }
    }

    /// - Parameters:
    ///   - id: Its identity, the same across launches.
    ///   - name: What its card is called.
    ///   - description: What it finds and why that's worth a look.
    ///   - symbol: Its SF Symbol.
    ///   - color: Its color.
    ///   - rule: What it matches.
    ///   - tables: How the event tables mark its events.
    ///   - isEnabled: Is it on?
    ///   - tactic: The ATT&CK tactic it's for.
    ///   - technique: The ATT&CK technique it finds.
    ///   - severity: How strong a sign a match is.
    ///   - revision: Which version of a pack's indicator it is.
    ///   - minEngine: The oldest Mac Monitor that can run it.
    public init(id: UUID = UUID(), name: String, description: String, symbol: String, color: Color, rule: Rule,
                tables: TableMarks = .dot, isEnabled: Bool = true, tactic: Tactic? = nil, technique: String? = nil,
                severity: IndicatorSeverity = .medium, revision: Int? = nil, minEngine: ReleaseVersion? = nil) {
        self.id = id
        self.name = name
        self.description = description
        self.symbol = symbol
        self.color = color
        self.rule = rule
        tableMarks = tables
        self.isEnabled = isEnabled
        self.tactic = tactic
        self.technique = technique
        self.severity = severity
        self.revision = revision
        self.minEngine = minEngine
    }

    /// An indicator whose rule is a predicate on one event.
    ///
    /// - Parameters:
    ///   - id: Its identity, the same across launches.
    ///   - name: What its card is called.
    ///   - description: What it finds and why that's worth a look.
    ///   - symbol: Its SF Symbol.
    ///   - color: Its color.
    ///   - predicate: The predicate an event matches.
    ///   - tables: How the event tables mark its events.
    ///   - isEnabled: Is it on?
    ///   - tactic: The ATT&CK tactic it's for.
    ///   - technique: The ATT&CK technique it finds.
    ///   - severity: How strong a sign a match is.
    public init(id: UUID = UUID(), name: String, description: String, symbol: String, color: Color, predicate: String,
                tables: TableMarks = .dot, isEnabled: Bool = true,
                tactic: Tactic? = nil, technique: String? = nil, severity: IndicatorSeverity = .medium) {
        self.init(id: id, name: name, description: description, symbol: symbol, color: color, rule: .event(predicate),
                  tables: tables, isEnabled: isEnabled, tactic: tactic, technique: technique, severity: severity)
    }

    /// Why its rule can't be used, or `nil` if it can. Its uses of collections are expanded first
    /// (``Rule/expanded(with:)``), and one that can't be, such as a `$name` no collection has, is the problem. Then a
    /// predicate compares one event at a time. A sequence's steps are each such a predicate, tied together as
    /// ``IndicatorSequence/problem`` checks, and so is a threshold's, counted as ``IndicatorThreshold/problem`` checks.
    /// One that needs a newer Mac Monitor says so (``isSupported``).
    ///
    /// - Parameter collections: The collections its predicates can name: the Mac's.
    /// - Returns: The reason, or `nil` when it can be used.
    public func problem(with collections: IndicatorCollections) -> String? {
        expandedProblem(with: collections) { rule in
            switch rule {
            case .event(let predicate): Self.problem(with: predicate)
            case .sequence(let sequence): sequence.problem
            case .threshold(let threshold): threshold.problem
            }
        }
    }

    /// Why it can't be used before its rule is read, or what a check of its rule finds once its uses of collections
    /// are expanded: what ``problem(with:)`` and ``sensorProblem(with:)`` share.
    ///
    /// - Parameters:
    ///   - collections: The collections its predicates can name.
    ///   - check: Why an expanded rule can't be used, or `nil` when it can.
    /// - Returns: That it needs a newer Mac Monitor, why its uses can't be expanded, or what `check` says.
    func expandedProblem(with collections: IndicatorCollections, _ check: (Rule) -> String?) -> String? {
        if let minEngine, !isSupported { return "It needs Mac Monitor \(minEngine) or later." }
        do throws(IndicatorCollections.UseProblem) {
            return check(try rule.expanded(with: collections))
        } catch {
            return error.description
        }
    }

    /// Why a predicate on one event can't be used, as ``problem(with:)`` says it. One that's only white space is
    /// empty, as a new sequence step's is.
    ///
    /// - Parameter predicate: The predicate.
    /// - Returns: The reason, or `nil` when it can be used.
    static func problem(with predicate: String) -> String? {
        guard predicate.contains(where: { !$0.isWhitespace }) else { return "The predicate is empty." }
        do {
            _ = try StreamFilter.Predicate(predicate, for: .indicator)
            return nil
        } catch {
            return (error as? CommandLineUsageError)?.message ?? error.localizedDescription
        }
    }
}


// MARK: - Searching
public extension Indicator {
    /// Does Settings > Indicators' search find it? Every word of the search has to be in its name, its description,
    /// its predicates, its tactic or its technique, ignoring case and accents.
    ///
    /// - Parameter search: What was typed. An empty one finds every indicator.
    /// - Returns: `true` when each word is found.
    func matches(search: String) -> Bool {
        let fields = [name, description, tactic?.name ?? "", tactic?.identifier ?? "", technique ?? ""]
            + rule.predicates.map(\.predicate)
        return search.split(whereSeparator: \.isWhitespace).allSatisfy { word in
            fields.contains { $0.localizedStandardContains(word) }
        }
    }
}


// MARK: - Switches
extension Indicator {
    /// Is it the same indicator with the same rule, whatever its switches, its tactic, technique and severity? The
    /// switches are whether it's on and how the tables mark its events. A pack's revision and minimum Mac Monitor
    /// aren't compared either: an entry saved before either existed, or under another revision, with the same rule is
    /// the same.
    ///
    /// - Parameters:
    ///   - other: Another indicator.
    ///   - collections: The collections its rule can name, for a comparison with a rule written another way.
    ///   - otherCollections: The collections the other's can name, or `nil` for the same.
    /// - Returns: `true` when only their switches, tactics, techniques, severities, revisions or minimum Mac Monitors
    ///   differ.
    func hasSameRule(as other: Indicator, using collections: IndicatorCollections = IndicatorCollections(),
                     and otherCollections: IndicatorCollections? = nil) -> Bool {
        var mine = aligned(with: other, using: collections, and: otherCollections)
        mine.copySwitches(from: other)
        mine.tactic = other.tactic
        mine.technique = other.technique
        mine.severity = other.severity
        mine.revision = other.revision
        mine.minEngine = other.minEngine
        return mine == other
    }

    /// Is its rule the same as another's, written either way? A pack's indicator is its expanded predicate or the same
    /// predicate naming the pack's collections (``expandedRule``), and one of them in common is one rule.
    ///
    /// - Parameter other: Another indicator.
    /// - Returns: `true` when they have a spelling of their rule in common.
    func writesSameRule(as other: Indicator) -> Bool {
        let theirs = [other.rule, other.expandedRule].compactMap { $0 }
        return [rule, expandedRule].compactMap { $0 }.contains(where: theirs.contains)
    }

    /// Spell its rule the way another indicator does when it's the same rule written the other way
    /// (``writesSameRule(as:)``), so a comparison of the two finds no difference in the rule.
    ///
    /// - Parameter other: The indicator to spell it like, such as a shipped one.
    mutating func alignRule(with other: Indicator) {
        guard writesSameRule(as: other) else { return }
        (rule, expandedRule) = (other.rule, other.expandedRule)
    }

    /// Spell its rule the way another indicator does when it's the same rule written the other way. That's so when
    /// they have a spelling in common (``writesSameRule(as:)``), or each expands to the same rule with its collections.
    /// The second is what a reader of a pack's answer has, since an indicator doesn't send its ``expandedRule``.
    ///
    /// - Parameters:
    ///   - other: The indicator to spell it like.
    ///   - collections: The collections its rule can name.
    ///   - otherCollections: The collections the other's can name, or `nil` for the same.
    /// - Returns: It, with its rule spelled as the other's when they're the same rule, otherwise as it was.
    func aligned(with other: Indicator, using collections: IndicatorCollections = IndicatorCollections(),
                 and otherCollections: IndicatorCollections? = nil) -> Indicator {
        var mine = self
        mine.alignRule(with: other)
        guard mine.rule != other.rule, let first = try? mine.rule.expanded(with: collections),
              let second = try? other.rule.expanded(with: otherCollections ?? collections), first == second else {
            return mine
        }
        (mine.rule, mine.expandedRule) = (other.rule, other.expandedRule)
        return mine
    }

    /// Is it every field the same as another's, the spelling of its rule aside (``aligned(with:using:and:)``)? Unlike
    /// ``hasSameRule(as:using:and:)`` it compares the switches, the tactic and the revision too.
    ///
    /// - Parameters:
    ///   - other: Another indicator.
    ///   - collections: The collections its rule can name.
    ///   - otherCollections: The collections the other's can name, or `nil` for the same.
    /// - Returns: `true` when nothing but how a pack's rule is written differs.
    func isEqual(ignoringRuleSpelling other: Indicator,
                 using collections: IndicatorCollections = IndicatorCollections(),
                 and otherCollections: IndicatorCollections? = nil) -> Bool {
        aligned(with: other, using: collections, and: otherCollections) == other
    }

    /// Take another indicator's switches.
    ///
    /// - Parameter other: The indicator whose switches to take.
    mutating func copySwitches(from other: Indicator) {
        isEnabled = other.isEnabled
        tableMarks = other.tableMarks
    }

    /// Take the switches a saved reference keeps. A switch it doesn't have stays as shipped.
    ///
    /// - Parameter reference: The saved reference.
    mutating func applySwitches(from reference: [String: Any]) {
        isEnabled = reference["isEnabled"] as? Bool ?? isEnabled
        if let names = reference["tableMarks"] as? [String] {
            tableMarks = TableMarks(names: names)
        } else if let marks = (reference["tableMark"] as? String).flatMap(TableMarks.init(legacy:)) {
            tableMarks = marks
        } else if let shows = reference["showsInTables"] as? Bool {
            showsInTables = shows
        }
    }

    /// Take the tactic, technique and severity a saved entry has. One it doesn't have, or one that isn't valid (such
    /// as a technique past ``Limits``), stays as shipped, and a `null` tactic or technique is none.
    ///
    /// - Parameter entry: The saved entry, a reference or an indicator in full.
    mutating func applyClassification(from entry: [String: Any]) {
        if let severity = (entry["severity"] as? String).flatMap(IndicatorSeverity.init(rawValue:)) {
            self.severity = severity
        }
        if let tactic = entry["tactic"] {
            self.tactic = tactic is NSNull ? nil : (tactic as? String).flatMap(Tactic.init(rawValue:)) ?? self.tactic
        }
        if let technique = entry["technique"] {
            if technique is NSNull {
                self.technique = nil
            } else if let technique = technique as? String, Self.isTechnique(technique) {
                self.technique = technique
            }
        }
    }
}


// MARK: - Indicator filter
/// The indicators whose events the Filters sheet shows only: one indicator, or any indicator. It's kept by identity,
/// and filters by the indicators each event's record lists (``StreamFilter/Predicate/listing(_:for:)``): the Security
/// Extension's stored verdicts when it has them, else the indicators matched as they are now. So it shows the events
/// the tables' dots mark.
public enum IndicatorSelection: Hashable {
    /// The events of every offered indicator that marks the tables.
    case any
    /// One indicator's events, by its identity.
    case indicator(UUID)

    /// The indicators it can filter by: every one that's on and whose predicate can be used with the set's
    /// collections (``Indicator/problem(with:)``), whether or not it marks the tables.
    ///
    /// - Parameter set: Every indicator, in order, and the collections they name.
    /// - Returns: Those that can be filtered by one at a time, as the set has them. Any indicator, under the Filters
    ///   button, shows the events of those that mark the tables.
    public static func offered(_ set: IndicatorSet) -> [Indicator] {
        let available = set.available
        return set.indicators.filter { $0.isEnabled && $0.problem(with: available) == nil }
    }

    /// The indicators ``any`` filters by.
    ///
    /// - Parameter offered: The indicators offered, as ``offered(_:)`` picks them.
    /// - Returns: Those that mark the tables, in order.
    public static func marking(_ offered: [Indicator]) -> [Indicator] {
        offered.filter { !$0.tableMarks.isEmpty }
    }

    /// - Parameters:
    ///   - offered: The indicators offered, as ``offered(_:)`` picks them.
    ///   - audience: Who the predicate is for.
    /// - Returns: Its predicate, on the record's `indicators`: for ``any``, any offered indicator that marks the
    ///   tables. It's `nil` when no indicator it names is offered.
    public func predicate(offered: [Indicator], for audience: PredicateAudience) -> StreamFilter.Predicate? {
        switch self {
        case .any:
            return .listing(Self.marking(offered).map(\.id), for: audience)
        case .indicator(let id):
            return .listing(offered.filter { $0.id == id }.map(\.id), for: audience)
        }
    }
}
