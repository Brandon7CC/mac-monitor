//
//  IndicatorRuleDraft.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - Rule drafts
/// The indicator editor's rule part: a rule of each kind, and which kind is picked, so switching kind loses nothing.
/// It opens with an indicator's rule, and seeds the other kinds from that rule's predicate. ``rule`` is the picked
/// kind's rule, and stays the opened rule, byte for byte, until something is edited. A kind only looked at and switched
/// back from changes nothing.
///
/// A kind nobody has edited is seeded again from the kind being left each time it's picked, so it starts from the
/// latest predicate. One that has been edited, and the kind opened with a written predicate, keep what they hold. The
/// kind opened with nothing written, as a new indicator's, is seeded like the others once something is written.
public struct IndicatorRuleDraft: Hashable, Sendable {
    public typealias Kind = Indicator.Rule.Kind

    /// A sequence's settings: all of it but its steps.
    public struct SequenceSettings: Hashable, Sendable {
        /// Whether its steps must match in their order: Order.
        public var order: IndicatorSequence.Order
        /// The most seconds from the first step's event to the last's: Within.
        public var within: Int
        /// The key paths every step's event shares: All steps in.
        public var by: [String]
        /// How many steps must match: At least. An ordered sequence needs every step, so it's only picked for an
        /// unordered one.
        public var atLeast: Int
    }

    /// One of the predicates the draft holds.
    public enum PredicateTarget: Hashable, Sendable {
        /// A rule on one event's.
        case event
        /// A sequence's step's, by its id.
        case step(UUID)
        /// A threshold's.
        case threshold
    }

    /// The kind the rule was when the editor opened.
    public let openedKind: Kind
    /// The kind picked. ``select(_:runs:)`` changes it.
    public private(set) var kind: Kind
    /// A rule on one event's predicate.
    public var predicate: String {
        didSet { edited(.event, predicate, from: oldValue) }
    }
    /// A sequence's settings. Making it ordered makes it need every step.
    public var sequence: SequenceSettings {
        didSet {
            if sequence.order == .ordered, oldValue.order != .ordered { sequence.atLeast = steps.count }
            keepRowIDs(for: .sequence)
            edited(.sequence, sequence, from: oldValue)
        }
    }
    /// A sequence's steps, in their order. Edit one through ``subscript(step:)``.
    public internal(set) var steps: [Step] {
        didSet { edited(.sequence, steps, from: oldValue) }
    }
    /// A threshold.
    public var threshold: IndicatorThreshold {
        didSet {
            keepRowIDs(for: .threshold)
            edited(.threshold, threshold, from: oldValue)
        }
    }
    /// The step last edited, or picked in the editor's list of steps.
    var stepInFocus: UUID?
    /// The kinds that hold a seed nobody has edited.
    private var seeds: Set<Kind>
    /// The unit each window field shows, which only its popup changes, so a number typed in it stays in that unit.
    /// None yet, as the rule opens or the kind is seeded, shows the largest unit that holds the window whole.
    var windowUnits: [Window: IndicatorWindow.Unit] = [:]
    /// The seconds a threshold stays quiet once it tags, kept while its Suppress box is off so turning it on again
    /// brings them back.
    var suppressShown = Seed.suppress
    /// Each key path list's row ids, in its order (``keyIDs(in:)``).
    private var rowIDs: [KeyList: [UUID]] = [:]
    /// The key path lists whose popup shows Custom, picked while they may hold a named choice's key paths.
    var customScopes: Set<KeyList> = []

    /// - Parameter rule: The indicator's rule as the editor opens it.
    public init(_ rule: Indicator.Rule) {
        let opened = rule.predicates.first?.predicate ?? ""
        (openedKind, kind) = (rule.kind, rule.kind)
        predicate = opened
        (sequence, steps) = Self.seededSequence(opened)
        threshold = Self.seededThreshold(opened)
        let written = rule.predicates.contains { Self.isWritten($0.predicate) }
        seeds = Set(Kind.allCases).subtracting(written ? [rule.kind] : [])
        switch rule {
        case .event: break
        case .sequence(let opened): (sequence, steps) = Self.draft(of: opened)
        case .threshold(let opened): (threshold, suppressShown) = (opened, opened.suppress ?? Seed.suppress)
        }
        KeyList.allCases.forEach { keepRowIDs(for: $0) }
    }

    /// The picked kind's rule.
    public var rule: Indicator.Rule {
        switch kind {
        case .event: .event(predicate)
        case .sequence: .sequence(writtenSequence)
        case .threshold: .threshold(threshold)
        }
    }

    /// Mark a kind edited when one of its values changed, byte for byte (``identical(_:_:)``).
    ///
    /// - Parameters:
    ///   - kind: The kind.
    ///   - value: Its value now.
    ///   - old: Its value before.
    private mutating func edited<Value: Equatable>(_ kind: Kind, _ value: Value, from old: Value) {
        if !Self.identical(value, old) { seeds.remove(kind) }
    }

    /// Are two of its values the same, each string they hold byte for byte? `String`'s `==` takes canonically equal
    /// spellings as one, where a predicate's `==`, `!=` and `IN` compare bytes, so a write that only re-spells a
    /// constant, NFC to NFD, is an edit (``Indicator/isIdentical(to:)``).
    ///
    /// - Parameters:
    ///   - value: A value: a predicate, a sequence's settings or steps, a step, or a threshold.
    ///   - other: Another of its type.
    /// - Returns: Whether they're equal and each string in them, their stored properties' and elements' included, is
    ///   the same UTF-8.
    static func identical<Value: Equatable>(_ value: Value, _ other: Value) -> Bool {
        value == other && zip(strings(in: value), strings(in: other)).allSatisfy { $0.utf8.elementsEqual($1.utf8) }
    }

    /// - Parameter value: A value.
    /// - Returns: Every string it holds, in order: itself when it's one, else its stored properties' and elements'.
    ///   An id holds none, so its bytes aren't walked.
    private static func strings(in value: Any) -> [String] {
        if let string = value as? String { return [string] }
        return value is UUID ? [] : Mirror(reflecting: value).children.flatMap { strings(in: $0.value) }
    }
}


// MARK: - Kinds
public extension IndicatorRuleDraft {
    /// Can the editor switch to a kind? Only to one the Security Extension runs, or the kind opened, which is kept as
    /// it was.
    ///
    /// - Parameters:
    ///   - kind: The kind.
    ///   - runs: Does the Security Extension run a kind (``IndicatorEngine/runs(_:)``)?
    /// - Returns: Whether the Kind control may pick it.
    func canPick(_ kind: Kind, runs: (Kind) -> Bool) -> Bool {
        kind == openedKind || runs(kind)
    }

    /// Switch to a kind, as the Kind control's binding sets it, unless the Security Extension can't run it
    /// (``canPick(_:runs:)``). A kind nobody has edited is seeded first, from the first predicate written. The kind
    /// opened is left as it was while nothing is written, so it stays the opened rule.
    ///
    /// - Parameters:
    ///   - kind: The kind.
    ///   - runs: Does the Security Extension run a kind (``IndicatorEngine/runs(_:)``)?
    /// - Returns: Whether it's the kind picked now.
    @discardableResult
    mutating func select(_ kind: Kind, runs: (Kind) -> Bool) -> Bool {
        guard kind != self.kind else { return true }
        guard canPick(kind, runs: runs) else { return false }
        if seeds.contains(kind), kind != openedKind || Self.isWritten(seedSource) { seed(kind, from: seedSource) }
        self.kind = kind
        return true
    }

    /// The line the editor shows under the Kind control while it can't pick a kind, naming each one and the release
    /// that first runs the newest of them, as ``IndicatorEngine/olderNotice(than:running:to:)`` words it.
    ///
    /// - Parameter runs: Does the Security Extension run a kind (``IndicatorEngine/runs(_:)``)?
    /// - Returns: The line, or `nil` when every kind can be picked.
    func kindNotice(runs: (Kind) -> Bool) -> String? {
        let refused = Kind.allCases.filter { !canPick($0, runs: runs) }
        guard let newest = refused.map(\.since).max() else { return nil }
        return IndicatorEngine.olderNotice(than: newest, running: SavedIndicatorSet.listed(refused.map(\.plural)))
    }
}


// MARK: - Seeds
extension IndicatorRuleDraft {
    /// What a seeded sequence and threshold have besides the predicate: a minute's window, and one process, by its
    /// audit token, to count or tie steps by. A sequence's second step is left without a predicate to write.
    enum Seed {
        static let within = 60
        static let suppress = 300
        static let by = ["process.audit_token.pid", "process.audit_token.pidversion"]
        static let matches = 10
        static let stepNames = ["step_1", "step_2"]
    }

    /// What a kind nobody has edited is seeded from: the first predicate with more than white space, the one in
    /// focus first, then the picked kind's in order. So an empty step in focus never empties the other kinds.
    private var seedSource: String {
        let own = switch kind {
        case .event: [predicate]
        case .sequence: steps.map(\.predicate)
        case .threshold: [threshold.predicate]
        }
        let candidates = (focus.map { [self[predicate: $0]] } ?? []) + own
        return candidates.first(where: Self.isWritten) ?? ""
    }

    /// - Parameter predicate: A predicate.
    /// - Returns: Does it have more than white space?
    static func isWritten(_ predicate: String) -> Bool {
        !predicate.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    /// Seed a kind nobody has edited from a predicate.
    ///
    /// - Parameters:
    ///   - kind: The kind.
    ///   - predicate: The predicate: a rule on one event's, a threshold's or the step in focus's.
    private mutating func seed(_ kind: Kind, from predicate: String) {
        switch kind {
        case .event:
            self.predicate = predicate
        case .sequence:
            /// Steps first, so a sequence made ordered counts the new steps.
            let seeded = Self.seededSequence(predicate)
            steps = seeded.steps
            sequence = seeded.settings
            stepInFocus = nil
        case .threshold:
            threshold = Self.seededThreshold(predicate)
            suppressShown = Seed.suppress
        }
        seeds.insert(kind)
        Window.allCases.filter { $0.kind == kind }.forEach { windowUnits[$0] = nil }
    }

    /// - Parameter predicate: The predicate it counts.
    /// - Returns: A threshold of ten matches by one process within a minute, counting again at once after a tag.
    private static func seededThreshold(_ predicate: String) -> IndicatorThreshold {
        IndicatorThreshold(predicate: predicate, matches: Seed.matches, within: Seed.within, by: Seed.by)
    }

    /// - Parameter predicate: The first step's predicate.
    /// - Returns: An ordered sequence of two steps by one process within a minute, the second without a predicate.
    private static func seededSequence(_ predicate: String) -> (settings: SequenceSettings, steps: [Step]) {
        let steps = zip(Seed.stepNames, [predicate, ""]).map { Step(id: UUID(), name: $0, predicate: $1, joins: []) }
        return (SequenceSettings(order: .ordered, within: Seed.within, by: Seed.by, atLeast: steps.count), steps)
    }
}


// MARK: - Predicates
public extension IndicatorRuleDraft {
    /// The predicate in focus: the one the preview shows and Start from an Event writes. It's a rule on one
    /// event's or a threshold's, or a sequence's step's that was last edited or picked in the editor's list of steps.
    var focus: PredicateTarget? {
        switch kind {
        case .event: .event
        case .sequence: focusedStepID.map(PredicateTarget.step)
        case .threshold: .threshold
        }
    }

    /// The step in focus, which the editor's list of steps selects and opens: the one last edited or picked, else
    /// the first. `nil` only for a sequence without steps.
    var focusedStepID: UUID? {
        get { steps.first { $0.id == stepInFocus }?.id ?? steps.first?.id }
        set { stepInFocus = newValue }
    }

    /// One of its predicates, to edit. Editing a step's puts that step in focus.
    ///
    /// - Parameter target: Which predicate.
    subscript(predicate target: PredicateTarget) -> String {
        get {
            switch target {
            case .event: predicate
            case .step(let id): self[step: id].predicate
            case .threshold: threshold.predicate
            }
        }
        set {
            switch target {
            case .event: predicate = newValue
            case .step(let id): self[step: id].predicate = newValue
            case .threshold: threshold.predicate = newValue
            }
        }
    }
}


// MARK: - Windows and keys
public extension IndicatorRuleDraft {
    /// The editor's lists of key paths.
    enum KeyList: CaseIterable, Sendable {
        /// A sequence's All steps in.
        case sequence
        /// A threshold's Count per.
        case threshold

        /// How many key paths it may name.
        public var limit: Int {
            switch self {
            case .sequence: IndicatorSequence.Limits.byPaths
            case .threshold: IndicatorThreshold.Limits.byPaths
            }
        }
    }

    /// A list's key paths, each row as typed, empty and repeated ones included. The validation says what's wrong.
    ///
    /// - Parameter list: The list.
    subscript(keys list: KeyList) -> [String] {
        get { list == .sequence ? sequence.by : threshold.by }
        set { if list == .sequence { sequence.by = newValue } else { threshold.by = newValue } }
    }

    /// A list's rows' ids, in its order, for the editor's `ForEach`. Each lasts while its row is listed, so a field
    /// keeps its key path when a row above it is removed. The ids are only the draft's.
    ///
    /// - Parameter list: The list.
    /// - Returns: An id for each of its key paths.
    func keyIDs(in list: KeyList) -> [UUID] {
        rowIDs[list] ?? []
    }

    /// One row of a list by its id, for a row's binding. A row that's gone reads as empty and takes no change.
    ///
    /// - Parameters:
    ///   - id: The row's id.
    ///   - list: The list.
    subscript(key id: UUID, in list: KeyList) -> String {
        get { keyIDs(in: list).firstIndex(of: id).map { self[keys: list][$0] } ?? "" }
        set { if let index = keyIDs(in: list).firstIndex(of: id) { self[keys: list][index] = newValue } }
    }

    /// - Parameter list: The list.
    /// - Returns: Can it take another row? Not past its limit.
    func canAddKey(to list: KeyList) -> Bool {
        self[keys: list].count < list.limit
    }

    /// Add a row to a list, unless it's at its limit.
    ///
    /// - Parameters:
    ///   - path: The key path, or none yet.
    ///   - list: The list.
    /// - Returns: Whether it was added.
    @discardableResult
    mutating func addKey(_ path: String = "", to list: KeyList) -> Bool {
        guard canAddKey(to: list) else { return false }
        self[keys: list].append(path)
        return true
    }

    /// Remove a row from a list, and its id with it. A row that's gone is left alone.
    ///
    /// - Parameters:
    ///   - id: The row's id.
    ///   - list: The list.
    mutating func removeKey(_ id: UUID, from list: KeyList) {
        guard let index = keyIDs(in: list).firstIndex(of: id) else { return }
        rowIDs[list]?.remove(at: index)
        self[keys: list].remove(at: index)
    }

    /// What's wrong with one row, to show beside it: that it's empty, that a row above has its key path, or that it
    /// isn't a key path the Security Extension can compare, as the validation says it.
    ///
    /// - Parameters:
    ///   - id: The row's id.
    ///   - list: The list.
    /// - Returns: The problem, or `nil` when there's none or the row is gone.
    func keyProblem(of id: UUID, in list: KeyList) -> String? {
        let keys = self[keys: list]
        guard let index = keyIDs(in: list).firstIndex(of: id) else { return nil }
        guard !keys[index].isEmpty else { return "Choose a key path." }
        return keys[..<index].contains(keys[index]) ? "It's already listed." : Indicator.keyPathProblem(keys[index])
    }

    /// Keep one row id for each of a list's key paths: a new one for each row added last, and the last ones dropped
    /// for rows removed other than by ``removeKey(_:from:)``, which drops the row's own.
    ///
    /// - Parameter list: The list.
    private mutating func keepRowIDs(for list: KeyList) {
        let (ids, count) = (keyIDs(in: list), self[keys: list].count)
        guard ids.count != count else { return }
        rowIDs[list] = Array(ids.prefix(count)) + (ids.count..<max(ids.count, count)).map { _ in UUID() }
    }
}
