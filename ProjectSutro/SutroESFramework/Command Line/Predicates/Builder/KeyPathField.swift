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
    private let chevron = NSButton()

    override class var cellClass: AnyClass? {
        get { Cell.self }
        set {}
    }

    init() {
        super.init(frame: .zero)
        chevron.image = NSImage(systemSymbolName: "chevron.down", accessibilityDescription: "Show key paths")?
            .withSymbolConfiguration(.init(pointSize: 9, weight: .semibold))
        chevron.isBordered = false
        chevron.contentTintColor = .secondaryLabelColor
        chevron.refusesFirstResponder = true
        chevron.target = self
        chevron.action = #selector(clickedChevron)
        addSubview(chevron)
    }

    required init?(coder: NSCoder) {
        nil
    }

    override func layout() {
        super.layout()
        chevron.frame = NSRect(x: bounds.maxX - Self.chevronWidth - 2, y: 0, width: Self.chevronWidth,
                               height: bounds.height)
    }

    @objc private func clickedChevron() {
        chevronClicked()
    }

    /// The field's cell, which draws and edits its text clear of the chevron.
    final class Cell: NSTextFieldCell {
        override func drawingRect(forBounds rect: NSRect) -> NSRect {
            var drawn = super.drawingRect(forBounds: rect)
            drawn.size.width = max(drawn.width - KeyPathField.chevronWidth, 0)
            return drawn
        }

        override func cellSize(forBounds rect: NSRect) -> NSSize {
            var size = super.cellSize(forBounds: rect)
            size.width += KeyPathField.chevronWidth
            return size
        }
    }
}
