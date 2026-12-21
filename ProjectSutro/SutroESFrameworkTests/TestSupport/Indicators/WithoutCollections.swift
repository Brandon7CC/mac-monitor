//
//  WithoutCollections.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import CoreData
@testable import SutroESFramework


// MARK: - Indicators that name none of the Mac's collections
/// The framework's entry points that expand collections take the Mac's as a required parameter, so a caller can't
/// forget them. Most tests' indicators name none, and the shipped ones name only the linked pack's: these compile,
/// check and match them with the pack's collections and none of the Mac's own, under the names the entry points had
/// before collections.
extension CompiledIndicators {
    /// Compile a set of indicators that names none of the Mac's collections.
    ///
    /// - Parameters:
    ///   - indicators: The indicators, in order.
    ///   - defaults: Those Mac Monitor ships, by identity.
    ///   - pack: The indicator pack those are, or 0 for a build's own.
    ///   - previous: A set whose compiled predicates to reuse.
    convenience init(_ indicators: [Indicator], defaults: [UUID: Indicator] = shippedDefaults, pack: Int = 0,
                     reusing previous: CompiledIndicators? = nil) {
        self.init(indicators, defaults: defaults, pack: pack, collections: .shipped, reusing: previous)
    }
}


extension IndicatorReplay {
    /// Replay recorded events through indicators that name none of the Mac's collections.
    ///
    /// - Parameter indicators: The indicators to run, each turned on.
    init(_ indicators: [Indicator]) {
        self.init(indicators, collections: .shipped)
    }
}


extension IndicatorFile {
    /// Check indicators a request brings to a set with the linked pack's collections and none of the Mac's own.
    ///
    /// - Parameter indicators: The request's indicators.
    /// - Throws: ``IndicatorFileError`` for the first problem.
    static func validateIncoming(_ indicators: [Indicator]) throws(IndicatorFileError) {
        try validateIncoming(indicators, collections: .shipped)
    }
}


extension IndicatorSet {
    /// Indicators that name none of the Mac's collections, with the linked pack's.
    ///
    /// - Parameter indicators: The indicators, in order.
    init(_ indicators: [Indicator]) {
        self.init(indicators, collections: IndicatorCollections(), builtIn: .shipped)
    }
}


extension Indicator {
    /// Why its rule can't be used with the linked pack's collections alone (``problem(with:)``).
    var problem: String? { problem(with: .shipped) }

    /// Why the Security Extension can't run its rule with the linked pack's collections alone
    /// (``sensorProblem(with:)``).
    var sensorProblem: String? { sensorProblem(with: .shipped) }
}


extension IndicatorMatcher {
    /// - Parameter indicators: Indicators that name none of the Mac's collections, in order.
    convenience init(_ indicators: [Indicator]) {
        self.init(IndicatorSet(indicators))
    }
}


extension EventIndicatorMatcher {
    /// - Parameter indicators: Indicators that name none of the Mac's collections, in order.
    convenience init(_ indicators: [Indicator]) {
        self.init(IndicatorSet(indicators))
    }
}


extension RecordIndicators {
    /// - Parameter indicators: Indicators that name none of the Mac's collections, in order.
    convenience init(_ indicators: [Indicator]) {
        self.init(IndicatorSet(indicators))
    }

    /// - Parameters:
    ///   - indicators: Indicators that name none of the Mac's collections, in order.
    ///   - shipped: Mac Monitor's own indicators, by identity.
    ///   - pack: The indicator pack those are, or 0 for a build's own.
    convenience init(_ indicators: [Indicator], shipped: [UUID: Indicator], pack: Int = 0) {
        self.init(IndicatorSet(indicators), shipped: shipped, pack: pack)
    }
}


extension IndicatorSelection {
    /// - Parameter indicators: Indicators that name none of the Mac's collections, in order.
    /// - Returns: Those the Filters sheet offers (``offered(_:)``).
    static func offered(_ indicators: [Indicator]) -> [Indicator] {
        offered(IndicatorSet(indicators))
    }
}


extension FieldFilter {
    /// - Parameters:
    ///   - filters: The filters that are on.
    ///   - indicators: Indicators that name none of the Mac's collections, in order.
    /// - Returns: The rules the filters starve (``conflicts(of:with:)``).
    static func conflicts(of filters: Set<FieldFilter>, with indicators: [Indicator]) -> [FieldFilterConflict] {
        conflicts(of: filters, with: IndicatorSet(indicators))
    }
}


extension IndicatorAbout {
    /// - Parameters:
    ///   - indicator: An indicator that names none of the Mac's collections.
    ///   - baseline: The indicators Mac Monitor ships on this Mac.
    ///   - pack: Which pack they are.
    init(_ indicator: Indicator, baseline: [Indicator], pack: IndicatorPackStatus?) {
        self.init(indicator, baseline: baseline, pack: pack, collections: .shipped)
    }
}


extension StreamFilter.Predicate {
    /// Search events whose records list indicators that name none of the Mac's collections
    /// (``searching(indicators:_:)``).
    ///
    /// - Parameters:
    ///   - indicators: The indicators.
    ///   - body: Evaluates the predicate on the events.
    /// - Returns: What `body` returns.
    /// - Throws: What `body` throws.
    func searching<T>(indicators: @autoclosure () -> [Indicator], _ body: () throws -> T) rethrows -> T {
        try searching(indicators: IndicatorSet(indicators()), body)
    }

    /// - Parameter indicators: Indicators that name none of the Mac's collections.
    /// - Returns: What the store can narrow the events to (``storePredicate(listing:)``).
    func storePredicate(listing indicators: @autoclosure () -> [Indicator]) -> NSPredicate? {
        storePredicate(listing: IndicatorSet(indicators()))
    }
}


extension TelemetryExporter {
    /// - Parameters:
    ///   - container: The event store.
    ///   - pretty: Pretty-printed JSON or JSONL.
    ///   - indicators: Indicators that name none of the Mac's collections, which each record lists.
    convenience init(container: NSPersistentContainer, pretty: Bool, indicators: [Indicator]) {
        self.init(container: container, pretty: pretty, indicators: IndicatorSet(indicators))
    }
}


extension ExportEncoder {
    /// - Parameters:
    ///   - model: The event model.
    ///   - pretty: Pretty-print each record.
    ///   - indicators: Indicators that name none of the Mac's collections, matched for an event that carries no
    ///     verdicts.
    convenience init(model: NSManagedObjectModel, pretty: Bool = false, indicators: [Indicator]) {
        self.init(model: model, pretty: pretty, indicators: IndicatorSet(indicators))
    }
}


extension StreamCommand {
    /// - Parameters:
    ///   - echoed: The filters the Security Extension applied.
    ///   - indicators: Indicators that name none of the Mac's collections.
    /// - Returns: A warning for each rule they starve (``starvedIndicators(echoed:indicators:)``).
    static func starvedIndicators(echoed: [String]?, indicators: [Indicator]) -> [String] {
        starvedIndicators(echoed: echoed, indicators: IndicatorSet(indicators))
    }
}


extension PredicateLayout {
    /// The lines an event passed, in a predicate that names none of the Mac's collections.
    ///
    /// - Parameters:
    ///   - matched: What the hit lists.
    ///   - eventType: The event's type, or `nil` when it isn't known.
    ///   - isWholeRule: Is the layout the whole rule the event matched?
    /// - Returns: The passed lines' places in ``lines``.
    func passedLines(by matched: [IndicatorMatchedField], eventType: String? = nil,
                     isWholeRule: Bool = true) -> IndexSet {
        passedLines(by: matched, eventType: eventType, isWholeRule: isWholeRule, collections: .shipped)
    }
}
