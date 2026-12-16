//
//  KeyPathField.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/10/26.
//

import AppKit


// MARK: - Key path field
/// The builder's key chooser: a text field with a chevron at its end, as a combo box has. The chevron shows the key
/// list (``KeyPathList``), which is as wide as its key paths rather than the field.
final class KeyPathField: NSTextField {
    /// The chevron's width, which the text stays clear of.
    static let chevronWidth: CGFloat = 18
    /// Called when the chevron is clicked.
    var chevronClicked: () -> Void = {}
    private lazy var chevron = Self.chevron(describing: "Show key paths", target: self,
                                            action: #selector(clickedChevron))

    override class var cellClass: AnyClass? {
        get { Cell.self }
        set {}
    }

    init() {
        super.init(frame: .zero)
        addSubview(chevron)
    }

    required init?(coder: NSCoder) {
        nil
    }

    override func layout() {
        super.layout()
        chevron.frame = Self.chevronFrame(in: bounds)
    }

    /// The chevron was clicked.
    @objc private func clickedChevron() {
        chevronClicked()
    }

    /// A field's chevron, as a combo box has at its end.
    ///
    /// - Parameters:
    ///   - description: What it shows, for VoiceOver.
    ///   - target: The field.
    ///   - action: What a click does.
    /// - Returns: The chevron, which never takes the focus from the field.
    static func chevron(describing description: String, target: AnyObject, action: Selector) -> NSButton {
        let chevron = NSButton()
        chevron.image = NSImage(systemSymbolName: "chevron.down", accessibilityDescription: description)?
            .withSymbolConfiguration(.init(pointSize: 9, weight: .semibold))
        chevron.isBordered = false
        chevron.contentTintColor = .secondaryLabelColor
        chevron.refusesFirstResponder = true
        chevron.target = target
        chevron.action = action
        return chevron
    }

    /// - Parameter bounds: A field's bounds.
    /// - Returns: Where its chevron goes, at its end.
    static func chevronFrame(in bounds: NSRect) -> NSRect {
        NSRect(x: bounds.maxX - chevronWidth - 2, y: 0, width: chevronWidth, height: bounds.height)
    }

    /// - Parameter rect: A field's inside.
    /// - Returns: The part clear of its chevron.
    static func clearOfChevron(_ rect: NSRect) -> NSRect {
        var clear = rect
        clear.size.width = max(rect.width - chevronWidth, 0)
        return clear
    }

    /// The field's cell, which draws and edits its text clear of the chevron.
    final class Cell: NSTextFieldCell {
        override func drawingRect(forBounds rect: NSRect) -> NSRect {
            KeyPathField.clearOfChevron(super.drawingRect(forBounds: rect))
        }

        override func cellSize(forBounds rect: NSRect) -> NSSize {
            var size = super.cellSize(forBounds: rect)
            size.width += KeyPathField.chevronWidth
            return size
        }
    }
}
