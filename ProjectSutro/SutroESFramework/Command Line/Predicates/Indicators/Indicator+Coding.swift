//
//  Indicator+Coding.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - Coding
extension Indicator {
    private enum CodingKeys: String, CodingKey {
        case id, name, description, symbol, color, predicate, tableMarks, isEnabled, tactic, technique, severity
        case kind, sequence, threshold, revision, minEngine
        /// How builds before ``tableMarks`` saved the marks, still read: one choice, or whether the symbol showed.
        case tableMark, showsInTables
        /// What Mac Monitor 3.0 and the 3.1 betas called ``description``, still read.
        case explanation
    }

    /// Decode an indicator. Only its name and predicate are needed, so one written by hand to share imports
    /// (``IndicatorExchange``): it's a new, orange, magnifying glass that's on and marks the tables with a dot. One
    /// saved before ``tableMarks`` has the one `tableMark` chosen (``TableMarks/init(legacy:)``), or earlier still
    /// `showsInTables`: its symbol and dot, or else the dot. A tactic this build doesn't know is none, and a severity
    /// that's missing or unknown is medium. A description saved as `explanation`, as earlier builds saved it, is read
    /// too, and keys this build doesn't know, such as the `rendering`, `palette`, `showsInCorrelation` and
    /// `showsInGroups` earlier builds wrote, are ignored. Its name, description, symbol and technique have to
    /// be within ``Limits``. Its `kind` says what its rule is (``Rule/Kind``): none, or `event`, is a `predicate`,
    /// `sequence` is a `sequence`, and `threshold` a `threshold`. A kind this build doesn't know isn't read. A pack's
    /// `revision` and `minEngine` are read when present.
    ///
    /// - Parameter decoder: The decoder.
    /// - Throws: When its name or rule is missing, a key isn't what it should be, a field is past its limit, or it's a
    ///   kind of rule this build doesn't know.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let kind = try container.decodeIfPresent(String.self, forKey: .kind)
        switch kind.map(Rule.Kind.init(rawValue:)) ?? .event {
        case .event:
            rule = .event(try container.decode(String.self, forKey: .predicate))
        case .sequence:
            rule = .sequence(try container.decode(IndicatorSequence.self, forKey: .sequence))
        case .threshold:
            rule = .threshold(try container.decode(IndicatorThreshold.self, forKey: .threshold))
        case nil:
            throw DecodingError.dataCorruptedError(forKey: .kind, in: container, debugDescription: """
                It's a rule of kind \(kind ?? ""), which this Mac Monitor can't run. Update Mac Monitor to use it.
                """)
        }
        revision = try container.decodeIfPresent(Int.self, forKey: .revision)
        minEngine = try container.decodeIfPresent(ReleaseVersion.self, forKey: .minEngine)
        id = try container.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        name = try container.decode(String.self, forKey: .name)
        description = try container.decodeIfPresent(String.self, forKey: .description)
            ?? container.decodeIfPresent(String.self, forKey: .explanation) ?? ""
        symbol = try container.decodeIfPresent(String.self, forKey: .symbol) ?? "exclamationmark.magnifyingglass"
        color = try container.decodeIfPresent(Color.self, forKey: .color) ?? .orange
        isEnabled = try container.decodeIfPresent(Bool.self, forKey: .isEnabled) ?? true
        if let names = try container.decodeIfPresent([String].self, forKey: .tableMarks) {
            tableMarks = TableMarks(names: names)
        } else if let legacy = try container.decodeIfPresent(String.self, forKey: .tableMark) {
            guard let marks = TableMarks(legacy: legacy) else {
                throw DecodingError.dataCorruptedError(forKey: .tableMark, in: container,
                                                       debugDescription: "'\(legacy)' isn't a table mark.")
            }
            tableMarks = marks
        } else {
            let shows = try container.decodeIfPresent(Bool.self, forKey: .showsInTables) == true
            tableMarks = shows ? [.dot, .symbol] : .dot
        }
        tactic = (try? container.decodeIfPresent(String.self, forKey: .tactic)).flatMap { $0 }
            .flatMap(Tactic.init(rawValue:))
        technique = try container.decodeIfPresent(String.self, forKey: .technique)
        severity = (try? container.decodeIfPresent(String.self, forKey: .severity)).flatMap { $0 }
            .flatMap(IndicatorSeverity.init(rawValue:)) ?? .medium
        if let problem = limitProblem {
            throw DecodingError.dataCorruptedError(forKey: .name, in: container, debugDescription: problem)
        }
    }

    /// Encode an indicator, its marks by name: `["dot", "symbol"]`. A rule on one event is its `predicate`, with no
    /// `kind`, as builds before sequences wrote it. A sequence is `kind` `sequence` and its `sequence`, and a
    /// threshold `kind` `threshold` and its `threshold`, never a top-level `predicate`, so no build reads either as a
    /// rule on one event.
    ///
    /// - Parameter encoder: The encoder.
    /// - Throws: When a value can't be encoded.
    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(id, forKey: .id)
        try container.encode(name, forKey: .name)
        try container.encode(description, forKey: .description)
        try container.encode(symbol, forKey: .symbol)
        try container.encode(color, forKey: .color)
        switch rule {
        case .event(let predicate):
            try container.encode(predicate, forKey: .predicate)
        case .sequence(let sequence):
            try container.encode(Rule.Kind.sequence.rawValue, forKey: .kind)
            try container.encode(sequence, forKey: .sequence)
        case .threshold(let threshold):
            try container.encode(Rule.Kind.threshold.rawValue, forKey: .kind)
            try container.encode(threshold, forKey: .threshold)
        }
        try container.encode(tableMarks.names, forKey: .tableMarks)
        try container.encode(isEnabled, forKey: .isEnabled)
        try container.encodeIfPresent(tactic, forKey: .tactic)
        try container.encodeIfPresent(technique, forKey: .technique)
        try container.encode(severity, forKey: .severity)
        try container.encodeIfPresent(revision, forKey: .revision)
        try container.encodeIfPresent(minEngine, forKey: .minEngine)
    }
}
