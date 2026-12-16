//
//  SetValueField.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/15/26.
//

import AppKit


// MARK: - Set value field
/// A row's set of values, as tokens on one line. A builder's rows are all one height, so the tokens can't wrap. When
/// they don't all fit, the field shows the ones that do, then a badge with how many more there are, such as `+3`.
/// Clicking the field edits it, and its tokens scroll while it's edited. Its help lists every value, one a line.
final class SetValueField: NSTokenField {
    /// The badge over the field's end, which covers the token it cuts.
    private let badge = HiddenTokensBadge()

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        addSubview(badge)
    }

    required init?(coder: NSCoder) {
        nil
    }

    override var objectValue: Any? {
        didSet { updateBadge() }
    }

    override func setFrameSize(_ newSize: NSSize) {
        super.setFrameSize(newSize)
        updateBadge()
    }

    override func becomeFirstResponder() -> Bool {
        let became = super.becomeFirstResponder()
        updateBadge()
        return became
    }

    override func textDidEndEditing(_ notification: Notification) {
        super.textDidEndEditing(notification)
        updateBadge()
    }

    /// The tokens' widths, in order, as the field draws them, each with the space after it.
    var tokenWidths: [CGFloat] {
        let text = attributedStringValue
        var widths: [CGFloat] = []
        text.enumerateAttribute(.attachment, in: NSRange(location: 0, length: text.length)) { value, _, _ in
            if let cell = (value as? NSTextAttachment)?.attachmentCell { widths.append(cell.cellSize().width) }
        }
        return widths
    }

    /// How many tokens the badge stands for, or 0 when every token fits or the field is being edited.
    private(set) var hiddenCount = 0

    /// Show the badge when tokens don't fit, over the end of the field's inside, from the last token that fits whole.
    /// AppKit adds the view that draws the tokens after the field is made, so the badge moves above it each time.
    private func updateBadge() {
        guard let cell else { return }
        var inside = cell.drawingRect(forBounds: bounds)
        inside.origin.x += Self.leadingPadding
        inside.size.width -= Self.leadingPadding
        let widths = currentEditor() == nil ? tokenWidths : []
        guard widths.reduce(0, +) > inside.width else {
            hiddenCount = 0
            badge.isHidden = true
            return
        }
        var shown = 0, end = inside.minX
        while shown < widths.count, end + widths[shown] + HiddenTokensBadge.width(for: widths.count - shown - 1)
                <= inside.maxX {
            end += widths[shown]
            shown += 1
        }
        hiddenCount = widths.count - shown
        badge.count = hiddenCount
        badge.frame = NSRect(x: end, y: inside.minY, width: max(inside.maxX - end, 0), height: inside.height)
        badge.isHidden = false
        if subviews.last !== badge { addSubview(badge, positioned: .above, relativeTo: nil) }
    }

    /// The text container's padding before the first token.
    private static let leadingPadding: CGFloat = 2

    /// Is the badge showing, above the view that draws the tokens?
    var badgeIsOnTop: Bool {
        !badge.isHidden && subviews.last === badge
    }
}


// MARK: - Badge
/// `+N` at the end of a set's field, on the field's own background so it hides the token it covers. Clicks go
/// through it to the field.
private final class HiddenTokensBadge: NSView {
    /// How many tokens it stands for.
    var count = 0 {
        didSet { needsDisplay = true }
    }

    /// The badge's text attributes.
    private static let attributes: [NSAttributedString.Key: Any] = [
        .font: NSFont.systemFont(ofSize: NSFont.smallSystemFontSize, weight: .medium),
        .foregroundColor: NSColor.secondaryLabelColor,
    ]
    /// The room around the badge's text.
    private static let padding = NSSize(width: 6, height: 1)

    /// - Parameter count: How many tokens it stands for.
    /// - Returns: The width the badge needs, with a gap before it.
    static func width(for count: Int) -> CGFloat {
        count == 0 ? 0 : text(for: count).size().width + 2 * padding.width + 4
    }

    /// - Parameter count: How many tokens it stands for.
    /// - Returns: `+N`, in the badge's attributes.
    private static func text(for count: Int) -> NSAttributedString {
        NSAttributedString(string: "+\(count)", attributes: attributes)
    }

    override func hitTest(_ point: NSPoint) -> NSView? {
        nil
    }

    override func draw(_ dirtyRect: NSRect) {
        NSColor.textBackgroundColor.setFill()
        bounds.fill()
        let text = Self.text(for: count)
        let size = text.size()
        let pill = NSRect(x: bounds.maxX - size.width - 2 * Self.padding.width, y: bounds.midY - size.height / 2
                            - Self.padding.height, width: size.width + 2 * Self.padding.width,
                          height: size.height + 2 * Self.padding.height)
        NSColor.quaternaryLabelColor.setFill()
        NSBezierPath(roundedRect: pill, xRadius: pill.height / 2, yRadius: pill.height / 2).fill()
        text.draw(at: NSPoint(x: pill.minX + Self.padding.width, y: pill.minY + Self.padding.height))
    }
}
