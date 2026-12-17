//
//  KeyPathList+Lines.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/16/26.
//

import AppKit


// MARK: - Lines
extension KeyPathList: NSTableViewDataSource, NSTableViewDelegate {
    func numberOfRows(in tableView: NSTableView) -> Int {
        lines.count
    }

    func tableView(_ tableView: NSTableView, isGroupRow row: Int) -> Bool {
        lines[row].choice == nil
    }

    func tableView(_ tableView: NSTableView, shouldSelectRow row: Int) -> Bool {
        lines[row].choice != nil
    }

    /// - Parameters:
    ///   - tableView: The list's table.
    ///   - row: A line.
    /// - Returns: A row drawn as if its panel were key, so the selection is the accent color, as a menu's is.
    func tableView(_ tableView: NSTableView, rowViewForRow row: Int) -> NSTableRowView? {
        EmphasizedRowView()
    }

    /// - Parameters:
    ///   - tableView: The list's table.
    ///   - tableColumn: The column, the key path's or what it holds.
    ///   - row: A line.
    /// - Returns: A line's label: a title, or a key path or what it holds. What it holds stays clear of the scroller.
    func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
        let label = NSTextField(labelWithString: "")
        label.lineBreakMode = .byTruncatingMiddle
        switch lines[row] {
        case .title(let title):
            label.stringValue = title
            label.font = .systemFont(ofSize: NSFont.smallSystemFontSize, weight: .semibold)
            label.textColor = .secondaryLabelColor
        case .keyPath(let choice) where tableColumn?.identifier.rawValue == "kind":
            guard choice.values == 0 else { return inset(ValuesTag(count: choice.values)) }
            label.stringValue = choice.kind
            label.font = Self.font
            label.textColor = .secondaryLabelColor
            label.alignment = .right
            label.toolTip = choice.summary
            return inset(label)
        case .keyPath(let choice):
            return KeyPathLineView(choice, font: Self.font, event: shortenedEvent)
        }
        return label
    }

    /// - Parameter view: What a key path holds, or how many values it has.
    /// - Returns: The view in a cell that keeps the scroller's width clear after it, and passes the line's selection
    ///   on to it.
    private func inset(_ view: NSView) -> NSView {
        let width = Self.kindWidth + Self.scrollerInset
        let cell = SelectionCellView(frame: NSRect(x: 0, y: 0, width: width, height: Self.lineHeight))
        view.frame = NSRect(x: 0, y: 0, width: Self.kindWidth, height: Self.lineHeight)
        view.autoresizingMask = [.width, .height]
        cell.addSubview(view)
        return cell
    }
}


// MARK: - Line views
/// A line's cell, which passes the line's selection on to a values tag in it.
final class SelectionCellView: NSTableCellView {
    override var backgroundStyle: NSView.BackgroundStyle {
        didSet { subviews.forEach { ($0 as? ValuesTag)?.isEmphasized = backgroundStyle == .emphasized } }
    }
}

/// A key path's line: its start, which names where it is, in gray, then the rest.
final class KeyPathLineView: NSTableCellView {
    private let choice: KeyPathChoices.Choice
    private let font: NSFont
    /// The event whose keys the line shows without their start, or `nil`.
    private let event: String?

    /// - Parameters:
    ///   - choice: The key path.
    ///   - font: The list's font.
    ///   - event: The event whose keys the line shows without their start, or `nil`.
    init(_ choice: KeyPathChoices.Choice, font: NSFont, event: String? = nil) {
        (self.choice, self.font, self.event) = (choice, font, event)
        super.init(frame: .zero)
        let label = NSTextField(labelWithString: "")
        label.toolTip = choice.summary
        label.translatesAutoresizingMaskIntoConstraints = false
        label.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        addSubview(label)
        textField = label
        NSLayoutConstraint.activate([
            label.leadingAnchor.constraint(equalTo: leadingAnchor),
            label.trailingAnchor.constraint(lessThanOrEqualTo: trailingAnchor),
            label.centerYAnchor.constraint(equalTo: centerYAnchor),
        ])
        restyle()
    }

    required init?(coder: NSCoder) {
        nil
    }

    override var backgroundStyle: NSView.BackgroundStyle {
        didSet { restyle() }
    }

    /// Draw the key path in the list's colors, or in the selection's.
    private func restyle() {
        let isSelected = backgroundStyle == .emphasized
        let style = NSMutableParagraphStyle()
        style.lineBreakMode = .byTruncatingMiddle
        let text = NSMutableAttributedString(string: PredicateEvent.shortKey(choice.path, event: event), attributes: [
            .font: font, .paragraphStyle: style,
            .foregroundColor: isSelected ? NSColor.alternateSelectedControlTextColor : .labelColor,
        ])
        let start = KeyPathChoices.prefix(of: choice.path, event: event) as NSString
        let prefix = NSRange(location: 0, length: start.length)
        text.addAttribute(.foregroundColor, value: isSelected
                          ? NSColor.alternateSelectedControlTextColor.withAlphaComponent(0.7) : .secondaryLabelColor,
                          range: prefix)
        textField?.attributedStringValue = text
    }
}

/// How many values the value picker lists for a key, in a capsule at the end of its line.
final class ValuesTag: NSView {
    /// What it says, as "28 values".
    let text: String
    /// Is its line selected, so it draws over the accent color?
    var isEmphasized = false {
        didSet { needsDisplay = true }
    }
    private static let font = NSFont.systemFont(ofSize: NSFont.smallSystemFontSize - 0.5, weight: .medium)

    /// - Parameter count: How many values.
    init(count: Int) {
        text = "\(count.formatted()) values"
        super.init(frame: .zero)
        setAccessibilityElement(true)
        setAccessibilityRole(.staticText)
        setAccessibilityLabel(text)
    }

    required init?(coder: NSCoder) {
        nil
    }

    override func draw(_ dirtyRect: NSRect) {
        let attributes: [NSAttributedString.Key: Any] = [.font: Self.font, .foregroundColor: NSColor.controlAccentColor]
        let size = (text as NSString).size(withAttributes: attributes)
        let capsule = NSRect(x: bounds.maxX - size.width - 12, y: bounds.midY - 8, width: size.width + 12, height: 16)
        (isEmphasized ? NSColor.white : NSColor.controlAccentColor.withAlphaComponent(0.15)).setFill()
        NSBezierPath(roundedRect: capsule, xRadius: 8, yRadius: 8).fill()
        (text as NSString).draw(at: NSPoint(x: capsule.minX + 6, y: capsule.midY - size.height / 2),
                                withAttributes: attributes)
    }
}
