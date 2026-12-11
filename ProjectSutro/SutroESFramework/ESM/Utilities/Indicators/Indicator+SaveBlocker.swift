//
//  Indicator+SaveBlocker.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/10/26.
//

import Foundation


// MARK: - Why Save is off
public extension Indicator {
    /// Why the indicator editor can't save the indicator as it's edited, which the editor's bar shows beside Save.
    ///
    /// - Parameters:
    ///   - problem: Why it can't be used: a field past its limit, or its rule's problem.
    ///   - sensorBlocks: Does the Security Extension refuse a rule changed in the editor?
    /// - Returns: The first reason, in plain words, or `nil` when Save may keep it. A name comes first, as it's the
    ///   first field.
    func saveBlocker(problem: String?, sensorBlocks: Bool) -> String? {
        if name.trimmingCharacters(in: .whitespaces).isEmpty { return "Name the indicator to save it." }
        if let problem { return problem }
        return sensorBlocks ? "The Security Extension can't run this rule." : nil
    }
}
