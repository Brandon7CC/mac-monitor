//
//  PredicateBuilder+Templates.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import AppKit


// MARK: - Templates
public extension PredicateBuilder {
    /// The builder's row templates: groups, then rows.
    ///
    /// - Parameter collections: The Mac's collections' names, which a row's collection menu offers.
    /// - Returns: The templates, for `NSPredicateEditor.rowTemplates`.
    static func templates(collections: [String]) -> [NSPredicateEditorRowTemplate] {
        let groups = [NSCompoundPredicate.LogicalType.and, .or, .not].map { NSNumber(value: $0.rawValue) }
        return [CompoundRowTemplate(compoundTypes: groups), ComparisonRowTemplate(collections: collections)]
    }

    /// An editor with the builder's templates, its groups nested at any depth, and always at least one row. Its rows
    /// move by their handles (``PredicateBuilderEditor``).
    ///
    /// - Parameter collections: The Mac's collections' names, which a row's collection menu offers.
    /// - Returns: The editor, empty until it's shown a predicate (``show(_:in:)``).
    @MainActor
    static func editor(collections: [String]) -> PredicateBuilderEditor {
        let editor = PredicateBuilderEditor()
        editor.rowTemplates = templates(collections: collections)
        editor.nestingMode = .compound
        editor.canRemoveAllRows = false
        editor.rowHeight = PredicateBuilderRowView.height + 6
        return editor
    }

    /// Show a predicate in an editor with the builder's templates, or one blank row for none. AppKit raises for a
    /// predicate no template matches, and leaves out a part none matches inside a group, so the predicate is read
    /// back and must be the same.
    ///
    /// - Parameters:
    ///   - predicate: A predicate ``refusal(of:)`` accepts, or `nil` for a new one.
    ///   - editor: The editor.
    /// - Returns: Does the editor show it exactly?
    @MainActor
    static func show(_ predicate: NSPredicate?, in editor: NSPredicateEditor) -> Bool {
        let shown = predicate ?? PredicateBuilderRow.blank.predicate
        do {
            try PredicateBridge.show(shown, in: editor)
        } catch {
            return false
        }
        /// A row's view isn't in the editor as it's given its row, so what it shows of an event's keys and which
        /// operators its key offers for the event are set now.
        rowViews(in: editor).forEach { $0.show($0.row) }
        return editor.objectValue as? NSPredicate == shown
    }

    /// The width an editor needs for each row's controls to read well (``PredicateBuilderRowView/readableWidth``),
    /// which is more than a field has for a row deep in groups, and less once those rows are gone.
    ///
    /// - Parameter editor: An editor with the builder's templates.
    /// - Returns: Its width now, with what its tightest row lacks, or less what that row has to spare. 0 with no
    ///   rows.
    @MainActor
    static func width(of editor: NSPredicateEditor) -> CGFloat {
        editor.layoutSubtreeIfNeeded()
        let tightest = rowViews(in: editor).compactMap(\.room).min()
        return tightest.map { editor.frame.width + PredicateBuilderRowView.readableWidth - $0 } ?? 0
    }

    /// - Parameter view: An editor, or a view in one.
    /// - Returns: The rows' views in it, in order.
    @MainActor
    internal static func rowViews(in view: NSView) -> [PredicateBuilderRowView] {
        (view as? PredicateBuilderRowView).map { [$0] } ?? view.subviews.flatMap(rowViews)
    }
}


// MARK: - Rows
/// The builder's row: a comparison, or `NOT` of one, as ``PredicateBuilderRow`` shows it. Its one view is a
/// ``PredicateBuilderRowView``, so `NSPredicateEditor` lays out, copies and reads a whole row at once, and the key
/// chooser, the operator menu and the value are the row view's own.
public final class ComparisonRowTemplate: NSPredicateEditorRowTemplate {
    /// The Mac's collections' names.
    private let collections: [String]
    /// The row's view, made when the editor first asks for it.
    private(set) lazy var rowView = PredicateBuilderRowView(collections: collections)

    /// - Parameter collections: The Mac's collections' names, which the row's collection menu offers.
    public init(collections: [String]) {
        self.collections = collections
        super.init(leftExpressions: [NSExpression(forKeyPath: "key")],
                   rightExpressionAttributeType: .stringAttributeType, modifier: .direct,
                   operators: [NSNumber(value: NSComparisonPredicate.Operator.equalTo.rawValue)], options: 0)
    }

    required init?(coder: NSCoder) {
        nil
    }

    public override var templateViews: [NSView] {
        [rowView]
    }

    /// Each row of the editor gets a copy, with a view of its own.
    public override func copy(with zone: NSZone? = nil) -> Any {
        ComparisonRowTemplate(collections: collections)
    }

    /// A comparison a row shows exactly, or `NOT` of one, is this template's.
    public override func match(for predicate: NSPredicate) -> Double {
        (try? PredicateBuilderRow(predicate)) == nil ? 0 : 1
    }

    /// A row has no rows inside it, `NOT` of a comparison included.
    public override func displayableSubpredicates(of predicate: NSPredicate) -> [NSPredicate]? {
        nil
    }

    public override func setPredicate(_ predicate: NSPredicate) {
        guard let row = try? PredicateBuilderRow(predicate) else { return }
        rowView.show(row)
    }

    public override func predicate(withSubpredicates subpredicates: [NSPredicate]?) -> NSPredicate {
        rowView.row.predicate
    }
}


// MARK: - Groups
/// The builder's group, as `NSPredicateEditor`'s stock template shows `AND`, `OR` and `NOT`: All, Any or None of the
/// following are true. The stock template shows `NOT` of an `OR` only. This one shows `NOT` of anything a row doesn't
/// show itself, as None of its one predicate, and reads a None group of one row back as `NOT` of that row. A handle
/// before the group's menu drags it (``PredicateRowHandle``).
public final class CompoundRowTemplate: NSPredicateEditorRowTemplate {
    /// The group's handle, made when the editor first asks for the row's views.
    private(set) lazy var handle = PredicateRowHandle()

    public override var templateViews: [NSView] {
        [handle] + super.templateViews
    }

    /// Each row of the editor gets a copy, with a handle of its own.
    ///
    /// - Parameter zone: Not used.
    /// - Returns: A template with the same group types and a new handle.
    public override func copy(with zone: NSZone? = nil) -> Any {
        CompoundRowTemplate(compoundTypes: compoundTypes ?? [])
    }

    /// `AND` and `OR` are groups. `NOT` is a group below a row's match, so `NOT` of a comparison a row shows, such as
    /// `NOT CONTAINS`, is that row.
    public override func match(for predicate: NSPredicate) -> Double {
        guard let compound = predicate as? NSCompoundPredicate else { return 0 }
        return compound.compoundPredicateType == .not ? 0.5 : 1
    }

    /// - Parameter predicate: A group's predicate.
    /// - Returns: The group's rows (``rows(of:)``), or `nil` for a predicate that isn't a group.
    public override func displayableSubpredicates(of predicate: NSPredicate) -> [NSPredicate]? {
        (predicate as? NSCompoundPredicate).map(Self.rows)
    }

    /// - Parameter compound: A group's predicate.
    /// - Returns: The group's rows. A None group's rows are an `OR`'s predicates, or its one predicate.
    static func rows(of compound: NSCompoundPredicate) -> [NSPredicate] {
        let parts = compound.subpredicates.compactMap { $0 as? NSPredicate }
        guard compound.compoundPredicateType == .not, let or = parts.first as? NSCompoundPredicate,
              or.compoundPredicateType == .or else { return parts }
        return or.subpredicates.compactMap { $0 as? NSPredicate }
    }

    public override func predicate(withSubpredicates subpredicates: [NSPredicate]?) -> NSPredicate {
        let predicate = super.predicate(withSubpredicates: subpredicates)
        guard (predicate as? NSCompoundPredicate)?.compoundPredicateType == .not, let parts = subpredicates,
              parts.count == 1 else { return predicate }
        return NSCompoundPredicate(notPredicateWithSubpredicate: parts[0])
    }
}
