//
//  Indicator+SaveBlocker.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/10/26.
//

import Foundation


// MARK: - Why Save is off
public extension Indicator {
    /// Does its rule have a condition: some predicate with more than white space?
    var hasCondition: Bool {
        rule.predicates.contains { !$0.predicate.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
    }

    /// Why the indicator editor can't save the indicator as it's edited, which the editor's bar shows beside Save.
    ///
    /// - Parameters:
    ///   - problem: Why it can't be used: a field past its limit, or its rule's problem.
    ///   - sensorBlocks: Does the Security Extension refuse a rule changed in the editor?
    /// - Returns: The first reason, in plain words, or `nil` when Save may keep it. A missing name and a missing
    ///   condition come first, together when both are missing, then a template's blank still to fill
    ///   (``templateBlanks``), then the rule's problem.
    func saveBlocker(problem: String?, sensorBlocks: Bool) -> String? {
        let named = !name.trimmingCharacters(in: .whitespaces).isEmpty
        switch (named, hasCondition) {
        case (false, false): return "Name it and add a condition to save it."
        case (false, true): return "Name the indicator to save it."
        case (true, false): return "Add a condition to save it."
        case (true, true): break
        }
        if let blank = templateBlanks.first { return "Fill in the \(blank) to save it." }
        if let problem { return problem }
        return sensorBlocks ? "The Security Extension can't run this rule." : nil
    }
}
