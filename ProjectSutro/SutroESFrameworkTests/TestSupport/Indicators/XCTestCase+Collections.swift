//
//  XCTestCase+Collections.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/9/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Collections and the indicators that use them
extension XCTestCase {
    /// A collection of the folders launchd reads property lists from, system wide and in each home folder.
    ///
    /// - Parameters:
    ///   - name: Its name: `launch_folders` unless given.
    ///   - entries: Its entries: the two LaunchAgents folders unless given.
    /// - Returns: The collection.
    func launchFolders(_ name: String = "launch_folders",
                       entries: [IndicatorCollection.Entry] = [.init(.subpath, "/Library/LaunchAgents"),
                                                               .init(.homeSubpath, "Library/LaunchAgents")])
        -> IndicatorCollection {
        IndicatorCollection(name: name, description: "Where launchd reads property lists.", holds: .paths,
                            entries: entries)
    }

    /// A collection of program names, which only `==` entries can match a name with.
    ///
    /// - Parameter entries: Its values, each a literal.
    /// - Returns: The collection, named `programs`.
    func programNames(_ entries: [String] = ["curl", "wget"]) -> IndicatorCollection {
        IndicatorCollection(name: "programs", holds: .processes, entries: entries.map { .init(.literal, $0) })
    }

    /// An indicator of someone's own that runs on an exec and uses a collection.
    ///
    /// - Parameters:
    ///   - name: Its name.
    ///   - keyPath: What it compares: the exec's target unless given.
    ///   - collection: The collection's name, without `$`.
    /// - Returns: The indicator.
    func collectionUser(_ name: String, comparing keyPath: String = "target_path",
                        in collection: String = "launch_folders") -> Indicator {
        ownIndicator(name, #"es_event_type == "ES_EVENT_TYPE_NOTIFY_EXEC" AND "# + "\(keyPath) IN $\(collection)")
    }
}
