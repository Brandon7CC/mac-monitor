//
//  IndicatorsPage.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - Settings > Indicators' pages
/// What Settings > Indicators shows beside its list: the indicators a row of the list picks (``IndicatorScope``), or
/// the Mac's collections, which the Collections row at the bottom of the list picks. The search field searches the
/// page shown: indicators on the indicators page, collections on the Collections page.
public enum IndicatorsPage: Hashable {
    /// The indicators a row of the list picks.
    case indicators(IndicatorScope)
    /// The Mac's collections.
    case collections

    /// The page Settings > Indicators opens on: every indicator.
    public static let start = IndicatorsPage.indicators(.all)

    /// The Collections row's name.
    public static let collectionsTitle = "Collections"

    /// The row of indicators it shows, or `nil` on the Collections page.
    public var scope: IndicatorScope? {
        if case .indicators(let scope) = self { return scope }
        return nil
    }

    /// The search field's placeholder.
    public var prompt: String {
        scope == nil ? "Search collections" : "Search indicators"
    }

    /// What the list's rows of indicators count and keep with: what's typed on the indicators page, and nothing on
    /// the Collections page, whose search finds collections.
    ///
    /// - Parameter search: What's typed in the search field.
    /// - Returns: The search the rows of indicators go by.
    public func indicatorSearch(_ search: String) -> String {
        scope == nil ? "" : search
    }

    /// The list's rows of indicators, in their groups (``IndicatorScope/groups(for:search:)``). The Collections row
    /// comes after them in a group of its own, always.
    ///
    /// - Parameters:
    ///   - indicators: Every indicator.
    ///   - search: What's typed in the search field.
    /// - Returns: The groups of rows, none empty.
    public func groups(for indicators: [Indicator], search: String) -> [[IndicatorScope]] {
        IndicatorScope.groups(for: indicators, search: indicatorSearch(search))
    }

    /// Is a row of indicators highlighted? The row picked, while nothing is searched for on the indicators page.
    ///
    /// - Parameters:
    ///   - row: A row of indicators.
    ///   - search: What's typed in the search field.
    /// - Returns: Whether it's drawn as picked.
    public func highlights(_ row: IndicatorScope, search: String) -> Bool {
        scope?.highlights(row, search: search) ?? false
    }

    /// Is the Collections row highlighted? Whenever its page shows, since its search stays on that page.
    public var highlightsCollections: Bool {
        self == .collections
    }

    /// The page to show once the list's rows change, such as when the last indicator of a tactic moves to another:
    /// every indicator in place of a row that's gone. The Collections page stays.
    ///
    /// - Parameter rows: The list's rows of indicators, as they are now.
    /// - Returns: The page.
    public func keeping(_ rows: [IndicatorScope]) -> IndicatorsPage {
        guard let scope, !rows.contains(scope) else { return self }
        return .start
    }
}
