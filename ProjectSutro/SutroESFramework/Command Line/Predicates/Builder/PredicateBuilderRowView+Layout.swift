//
//  PredicateBuilderRowView+Layout.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import AppKit


// MARK: - Layout
/// A row view reaches from its place in the editor's row to the row's minus and plus buttons, whatever width the
/// editor first saw it at. Its handle is first. A menu value is as wide as its title. The key chooser is as wide as
/// its key path, and the operator as its title, while a text or set value keeps its share of the row, or its least.
/// Rows at the same depth share their widest key chooser, room allowing, so their operators line up
/// (``PredicateBuilder/alignKeys(in:)``). In a narrow row, deep in groups, the key chooser gives up width first, then
/// the operator. A long key path is cut in the middle, and its help shows it whole.
extension PredicateBuilderRowView {
    /// The space between two controls, and before the row's buttons.
    static let gap: CGFloat = 6
    /// Where the key chooser starts, after the row's handle.
    static let leading = PredicateRowHandle.width + 2
    /// The narrowest a text or set value gets.
    static let valueWidth: CGFloat = 80
    /// The share of a row's controls a text or set value keeps, room allowing, so a long key path doesn't squeeze it.
    static let valueShare: CGFloat = 0.4
    /// The narrowest the key chooser gets.
    static let keyWidth: CGFloat = 64
    /// The narrowest the operator menu gets.
    static let operatorWidth: CGFloat = 60
    /// What's kept for the row's buttons before they're laid out.
    static let buttonsWidth: CGFloat = 80
    /// The width a row's controls need at their least: the handle, a key, an operator and a value. An editor grows
    /// wider than its field for a row deep in groups that has less (``PredicateBuilder/width(of:)``).
    static let readableWidth = leading + keyWidth + operatorWidth + valueWidth + 2 * gap
    /// How tall each kind of control is, measured once, as measuring takes a layout pass each time.
    private static let heights = (menu: NSPopUpButton().fittingSize.height, tokens: NSTokenField().fittingSize.height,
                                  text: NSTextField().fittingSize.height)
    /// How tall the view is: its tallest control, and room around it.
    static let height = max(heights.menu, heights.tokens, heights.text) + 4
    /// The view that measures a menu's width for a title.
    private static let measure = NSPopUpButton()

    /// `NSRuleEditor` sets a view's frame to the size it first had, each time it lays out a row, so the width is
    /// worked out again here from the row.
    override func setFrameSize(_ newSize: NSSize) {
        super.setFrameSize(NSSize(width: widthToButtons ?? newSize.width, height: newSize.height))
        layoutControls()
    }

    /// The width from the view's place in its row to the row's buttons, at least its controls' least, or `nil`
    /// before it's in a row.
    private var widthToButtons: CGFloat? {
        room.map { max($0, Self.leading + Self.keyWidth + Self.operatorWidth + Self.gap) }
    }

    /// The width from the view's place in its row to the row's buttons, less than nothing when they overlap it, or
    /// `nil` before it's in a row.
    var room: CGFloat? {
        guard let row = superview else { return nil }
        let buttons = row.subviews.compactMap { $0 as? NSButton }.map(\.frame.minX).filter { $0 > frame.minX }
        return (buttons.min() ?? row.bounds.width - Self.buttonsWidth) - Self.gap - frame.minX
    }

    /// Place the handle, then the controls across the view, each centered on its height.
    func layoutControls() {
        handle.frame.origin = NSPoint(x: 0, y: ((bounds.height - handle.frame.height) / 2).rounded())
        let width = bounds.width - Self.leading
        let value = valueView
        let stretches = value is NSTextField
        let menuWidth = (value as? NSPopUpButton).map { Self.width(of: $0.titleOfSelectedItem ?? "") } ?? 0
        let valueLeast = value == nil ? 0 : stretches ? max(Self.valueWidth, (width * Self.valueShare).rounded())
            : menuWidth
        let gaps = Self.gap * (value == nil ? 1 : 2)
        let room = width - valueLeast - gaps
        let operatorWidth = max(min(Self.width(of: operatorMenu.titleOfSelectedItem ?? ""), room - Self.keyWidth),
                                Self.operatorWidth)
        let keyWidth = max(min(max(wantedKeyWidth, sharedKeyWidth ?? 0), room - operatorWidth), Self.keyWidth)
        let valueWidth = stretches ? max(width - keyWidth - operatorWidth - gaps, 0) : menuWidth
        var x = Self.leading
        for (control, controlWidth) in [(keyField as NSControl, keyWidth), (operatorMenu, operatorWidth)]
            + (value.map { [($0, valueWidth)] } ?? []) {
            let height = Self.height(of: control)
            control.frame = NSRect(x: x, y: ((bounds.height - height) / 2).rounded(), width: controlWidth,
                                   height: height)
            x += controlWidth + Self.gap
        }
    }

    /// The width the key chooser wants for its key path.
    var wantedKeyWidth: CGFloat {
        (keyField.cell?.cellSize(forBounds: NSRect(x: 0, y: 0, width: 4_000, height: bounds.height)).width ?? 0) + 8
    }

    /// - Parameter control: One of the row's controls.
    /// - Returns: How tall it is.
    private static func height(of control: NSControl) -> CGFloat {
        switch control {
        case is NSPopUpButton: heights.menu
        case is NSTokenField: heights.tokens
        default: heights.text
        }
    }

    /// - Parameter title: A menu's title.
    /// - Returns: The width of a menu showing it.
    private static func width(of title: String) -> CGFloat {
        measure.removeAllItems()
        measure.addItem(withTitle: title)
        measure.sizeToFit()
        return measure.frame.width
    }
}


// MARK: - Columns
public extension PredicateBuilder {
    /// Line up the operators of rows at the same depth: each row's key chooser is as wide as the widest wanted among
    /// the rows that start where it does, as far as each row's room allows.
    ///
    /// - Parameter editor: The builder's editor, laid out.
    @MainActor
    static func alignKeys(in editor: NSPredicateEditor) {
        let rows = rowViews(in: editor)
        let depths = Dictionary(grouping: rows) { $0.convert(NSPoint.zero, to: editor).x.rounded() }
        for siblings in depths.values {
            let widest = siblings.map(\.wantedKeyWidth).max()
            siblings.forEach { $0.sharedKeyWidth = siblings.count > 1 ? widest : nil }
        }
    }
}
