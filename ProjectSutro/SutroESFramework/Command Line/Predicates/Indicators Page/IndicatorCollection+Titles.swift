//
//  IndicatorCollection+Titles.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - What a collection holds
public extension IndicatorCollection.Holds {
    /// Its name in Settings, in the Holds popup and a collection's row. Each is written only here.
    var title: String {
        switch self {
        case .paths: "Paths"
        case .processes: "Processes"
        case .fileTypes: "File types"
        case .commandLines: "Command lines"
        case .hosts: "Hosts"
        case .other: "Other"
        }
    }
}


// MARK: - How an entry matches
public extension IndicatorCollection.Entry.Kind {
    /// Its name in an entry's popup, read before the entry's value. Each is written only here.
    var title: String {
        switch self {
        case .literal: "Is"
        case .subpath: "Is in folder"
        case .prefix: "Starts with"
        case .suffix: "Ends with"
        case .contains: "Contains"
        case .like: "Is like"
        case .home: "Is in a home folder at"
        case .homeSubpath: "Is in a home folder's"
        case .homePrefix: "Starts in a home folder at"
        }
    }

    /// What it matches, with an example value, as its popup item's help.
    var help: String {
        switch self {
        case .literal:
            "That exact value, such as /bin/zsh."
        case .subpath:
            "The folder and everything in it, such as /Library/LaunchAgents."
        case .prefix:
            "Values that start with it, such as /private/tmp/."
        case .suffix:
            "Values that end with it, such as .plist."
        case .contains:
            "Values with it anywhere in them, such as /Contents/MacOS/."
        case .like:
            "Values that match the pattern, where * is any run of characters, such as /Users/*/Downloads/*.dmg."
        case .home:
            "That path in any user's home folder and root's, such as .zshrc."
        case .homeSubpath:
            "That folder in any user's home folder and root's, and everything in it, such as Library/LaunchAgents."
        case .homePrefix:
            "Paths in any user's home folder and root's that start with it, such as .config/."
        }
    }
}
