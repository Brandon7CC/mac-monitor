//
//  KeyPathChoices.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import AppKit


// MARK: - Key path choices
/// What the builder's key chooser lists: every key path a record has (``RecordKeyPaths``), and every field an
/// indicator reads of a process's ancestors (``LineageField``), sorted. While a key is typed, it lists the key paths
/// that start with it, then the ones that hold it elsewhere, ignoring case. It completes what's typed to the first key
/// path that starts with it.
final class KeyPathChoices: NSObject, NSComboBoxDataSource {
    /// Every key path it lists.
    static let all = Set(RecordKeyPaths.shared.paths + LineageField.all.map(\.path)).sorted()
    /// The text typed, which narrows the list. Empty lists every key path.
    var typed = "" {
        didSet { matches = Self.matching(typed) }
    }
    /// The key paths listed now.
    private(set) var matches = all

    /// - Parameter typed: Text typed in the key chooser.
    /// - Returns: The key paths that start with it, then the ones that hold it elsewhere, ignoring case, or every
    ///   one for nothing typed.
    static func matching(_ typed: String) -> [String] {
        guard !typed.isEmpty else { return all }
        let lowered = typed.lowercased()
        var starting: [String] = [], holding: [String] = []
        for path in all {
            let lower = path.lowercased()
            if lower.hasPrefix(lowered) {
                starting.append(path)
            } else if lower.contains(lowered) {
                holding.append(path)
            }
        }
        return starting + holding
    }

    func numberOfItems(in comboBox: NSComboBox) -> Int {
        matches.count
    }

    func comboBox(_ comboBox: NSComboBox, objectValueForItemAt index: Int) -> Any? {
        matches.indices.contains(index) ? matches[index] : nil
    }

    func comboBox(_ comboBox: NSComboBox, completedString string: String) -> String? {
        Self.all.first { $0.hasPrefix(string) }
    }

    func comboBox(_ comboBox: NSComboBox, indexOfItemWithStringValue string: String) -> Int {
        matches.firstIndex(of: string) ?? NSNotFound
    }
}
