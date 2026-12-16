//
//  ValuePicker+Outline.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/15/26.
//

import AppKit


// MARK: - Lines
/// One line of the value picker's outline, an object as `NSOutlineView` keeps its items. A group's values are its
/// children.
final class ValuePickerItem: NSObject {
    let line: ValuePickerModel.Line
    let children: [ValuePickerItem]

    /// - Parameters:
    ///   - line: What it shows.
    ///   - children: A group's values' lines.
    init(_ line: ValuePickerModel.Line, children: [ValuePickerItem] = []) {
        (self.line, self.children) = (line, children)
    }
}


// MARK: - Outline
/// The value picker's outline: one column, no header, a section's title on a line of its own. Space picks or puts
/// back the selected line's value.
final class ValuePickerOutline: NSOutlineView {
    /// Called when Space is pressed on a line.
    var toggleSelected: () -> Void = {}

    /// Make it one column with no header, which sends its action to the picker on a click.
    ///
    /// - Parameters:
    ///   - target: The picker.
    ///   - action: What a click does.
    func configure(target: AnyObject, action: Selector) {
        let column = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("line"))
        column.resizingMask = .autoresizingMask
        addTableColumn(column)
        outlineTableColumn = column
        headerView = nil
        columnAutoresizingStyle = .uniformColumnAutoresizingStyle
        rowHeight = 22
        indentationPerLevel = 14
        floatsGroupRows = false
        backgroundColor = .clear
        style = .plain
        self.target = target
        self.action = action
        setAccessibilityLabel("Values")
    }

    override func keyDown(with event: NSEvent) {
        guard event.charactersIgnoringModifiers == " " else { return super.keyDown(with: event) }
        toggleSelected()
    }

    /// - Parameter row: A row.
    /// - Returns: Can it be selected? A section's title can't.
    func isSelectable(_ row: Int) -> Bool {
        guard let item = item(atRow: row) as? ValuePickerItem, case .section = item.line else { return row >= 0 }
        return false
    }
}


// MARK: - Data source and delegate
extension ValuePicker: NSOutlineViewDataSource, NSOutlineViewDelegate {
    func outlineView(_ outlineView: NSOutlineView, numberOfChildrenOfItem item: Any?) -> Int {
        (item as? ValuePickerItem)?.children.count ?? items.count
    }

    func outlineView(_ outlineView: NSOutlineView, child index: Int, ofItem item: Any?) -> Any {
        (item as? ValuePickerItem)?.children[index] ?? items[index]
    }

    func outlineView(_ outlineView: NSOutlineView, isItemExpandable item: Any) -> Bool {
        !((item as? ValuePickerItem)?.children.isEmpty ?? true)
    }

    func outlineView(_ outlineView: NSOutlineView, isGroupItem item: Any) -> Bool {
        if case .section = (item as? ValuePickerItem)?.line { return true }
        return false
    }

    func outlineView(_ outlineView: NSOutlineView, shouldSelectItem item: Any) -> Bool {
        !self.outlineView(outlineView, isGroupItem: item)
    }

    func outlineViewItemDidExpand(_ notification: Notification) {
        (notification.userInfo?["NSObject"] as? ValuePickerItem).map { groupToggled($0, isExpanded: true) }
    }

    func outlineViewItemDidCollapse(_ notification: Notification) {
        (notification.userInfo?["NSObject"] as? ValuePickerItem).map { groupToggled($0, isExpanded: false) }
    }

    /// - Parameters:
    ///   - outlineView: The outline.
    ///   - tableColumn: Its one column, or `nil` for a section's title, which spans it.
    ///   - item: A line.
    /// - Returns: A section's title, or a group's or a value's line with its checkbox, detail and count.
    func outlineView(_ outlineView: NSOutlineView, viewFor tableColumn: NSTableColumn?, item: Any) -> NSView? {
        guard let item = item as? ValuePickerItem else { return nil }
        switch item.line {
        case .section:
            let view = reused(SectionLineView.self, in: outlineView)
            show(item, in: view)
            return view
        case .group(let group):
            let view = reused(PickerLineView.self, in: outlineView)
            let state = model.state(of: group)
            let held = group.values.filter(model.contains).count
            view.show(group.name, isMonospaced: false, state: state == .all ? .on : state == .some ? .mixed : .off,
                      detail: held > 0 && held < group.values.count ? "\(held) of \(group.values.count)"
                        : "\(group.values.count)",
                      count: nil, most: 0, picker: self)
            return view
        case .value(let value):
            let view = reused(PickerLineView.self, in: outlineView)
            view.show(value.isEmpty ? PredicateBuilderRowView.emptyMember : value, isMonospaced: true,
                      state: model.contains(value) ? .on : .off, detail: model.description(of: value),
                      count: model.count(of: value), most: model.mostSeen, picker: self)
            return view
        }
    }

    /// - Parameters:
    ///   - type: A line's view type.
    ///   - outlineView: The outline.
    /// - Returns: A view of the type the outline has done with, or a new one.
    private func reused<View: NSTableCellView>(_ type: View.Type, in outlineView: NSOutlineView) -> View {
        let identifier = NSUserInterfaceItemIdentifier(String(describing: type))
        if let view = outlineView.makeView(withIdentifier: identifier, owner: nil) as? View { return view }
        let view = View()
        view.identifier = identifier
        return view
    }
}


// MARK: - Line views
/// A section's title, with how many values it has where that helps.
final class SectionLineView: NSTableCellView {
    private let title = NSTextField(labelWithString: "")
    /// How many values the section has, or nothing.
    let count = NSTextField(labelWithString: "")

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        for label in [title, count] {
            label.font = .systemFont(ofSize: NSFont.smallSystemFontSize, weight: .semibold)
            label.textColor = .secondaryLabelColor
        }
        let stack = NSStackView(views: [title, NSView(), count])
        PickerLineView.fill(self, with: stack)
    }

    required init?(coder: NSCoder) {
        nil
    }

    /// - Parameters:
    ///   - text: The section's title.
    ///   - count: How many values it has, or `nil`.
    func show(_ text: String, count number: Int?) {
        title.stringValue = text
        count.stringValue = number.map(String.init) ?? ""
    }
}

/// A value's or a group's line: a checkbox, the value or the group's name, a description or how many values the
/// group has, then, for a value the trace has, a bar as long as its share of the most common value's events, on a
/// log scale, and its count.
final class PickerLineView: NSTableCellView {
    private let checkbox = NSButton(checkboxWithTitle: "", target: nil, action: nil)
    private let value = NSTextField(labelWithString: "")
    private let detail = NSTextField(labelWithString: "")
    private let bar = SeenBar()
    private let count = NSTextField(labelWithString: "")
    /// The count's width, which every line of the list shares so their bars start at one point.
    private lazy var countWidth = count.widthAnchor.constraint(equalToConstant: Self.countWidth(most: 0))

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        checkbox.allowsMixedState = true
        value.lineBreakMode = .byTruncatingMiddle
        value.setContentCompressionResistancePriority(.defaultLow + 1, for: .horizontal)
        detail.textColor = .secondaryLabelColor
        detail.font = .systemFont(ofSize: NSFont.smallSystemFontSize)
        detail.lineBreakMode = .byTruncatingTail
        detail.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        count.textColor = .secondaryLabelColor
        count.font = Self.countFont
        count.alignment = .right
        let spacer = NSView()
        spacer.setContentHuggingPriority(.init(1), for: .horizontal)
        let stack = NSStackView(views: [checkbox, value, detail, spacer, bar, count])
        stack.spacing = 6
        Self.fill(self, with: stack)
        bar.widthAnchor.constraint(equalToConstant: SeenBar.width).isActive = true
        countWidth.isActive = true
    }

    required init?(coder: NSCoder) {
        nil
    }

    /// - Parameters:
    ///   - text: The value or the group's name.
    ///   - isMonospaced: Is it a value, in the predicate's font?
    ///   - state: The checkbox's state.
    ///   - detail: What the value means, or how many of the group's values the set has, or `nil`.
    ///   - count: How many of the trace's events have the value, or `nil`.
    ///   - most: The most events any value has.
    ///   - picker: The picker, which the checkbox tells.
    func show(_ text: String, isMonospaced: Bool, state: NSControl.StateValue, detail note: String?, count number: Int?,
              most: Int, picker: ValuePicker) {
        value.stringValue = text
        value.font = isMonospaced ? .monospacedSystemFont(ofSize: NSFont.smallSystemFontSize + 0.5, weight: .regular)
            : .systemFont(ofSize: NSFont.systemFontSize)
        value.toolTip = text
        checkbox.state = state
        checkbox.target = picker
        checkbox.action = #selector(ValuePicker.clickedCheckbox(_:))
        checkbox.setAccessibilityLabel(text)
        detail.stringValue = note ?? ""
        detail.isHidden = note == nil
        bar.share = number.map { SeenBar.share(of: $0, most: most) }
        bar.isHidden = number == nil
        count.stringValue = number.map { $0.formatted() } ?? ""
        countWidth.constant = Self.countWidth(most: most)
    }

    /// A count's font.
    private static let countFont = NSFont.monospacedDigitSystemFont(ofSize: NSFont.smallSystemFontSize,
                                                                    weight: .regular)

    /// The width that fits every count in a list.
    ///
    /// The most common value's count is the longest, as every digit is the same width.
    ///
    /// - Parameter most: The most events any value has.
    /// - Returns: The width of that count, and no less than 34 points.
    static func countWidth(most: Int) -> CGFloat {
        let text = most.formatted() as NSString
        return max(34, (text.size(withAttributes: [.font: countFont]).width + 4).rounded(.up))
    }

    /// Lay a stack out across a line, centered.
    ///
    /// - Parameters:
    ///   - view: The line's view.
    ///   - stack: Its controls.
    static func fill(_ view: NSView, with stack: NSStackView) {
        stack.orientation = .horizontal
        stack.alignment = .centerY
        stack.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 2),
            stack.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -6),
            stack.centerYAnchor.constraint(equalTo: view.centerYAnchor),
        ])
    }
}

/// A bar as long as a value's share of the trace's events, beside its count.
final class SeenBar: NSView {
    /// The longest bar.
    static let width: CGFloat = 44
    /// How long it is, from 0 to 1, or `nil` for none.
    var share: Double? {
        didSet { needsDisplay = true }
    }

    /// - Parameters:
    ///   - count: A value's events.
    ///   - most: The most events any value has.
    /// - Returns: Its share on a log scale, so a value with a few events still shows beside one with thousands.
    static func share(of count: Int, most: Int) -> Double {
        guard most > 0 else { return 0 }
        return log10(Double(count) + 1) / log10(Double(most) + 1)
    }

    override var intrinsicContentSize: NSSize {
        NSSize(width: Self.width, height: 4)
    }

    override func draw(_ dirtyRect: NSRect) {
        guard let share else { return }
        let length = max(3, (bounds.width * share).rounded())
        let bar = NSRect(x: 0, y: bounds.midY - 2, width: length, height: 4)
        NSColor.controlAccentColor.withAlphaComponent(0.55).setFill()
        NSBezierPath(roundedRect: bar, xRadius: 2, yRadius: 2).fill()
    }
}
