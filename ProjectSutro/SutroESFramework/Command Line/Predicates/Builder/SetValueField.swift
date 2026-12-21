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
/// Clicking the field edits it, and its tokens scroll while it's edited. Its help lists every value, one a line. A
/// chevron at its end opens the value picker (``ValuePicker``).
final class SetValueField: NSTokenField {
    /// The badge over the field's end, which covers the token it cuts.
    private let badge = HiddenTokensBadge()
    /// The chevron that opens the value picker.
    private lazy var chevron = KeyPathField.chevron(describing: "Show values", target: self,
                                                    action: #selector(clickedChevron))
    /// Called when the chevron is clicked.
    var chevronClicked: () -> Void = {}
    /// Called when the field leaves its window, as the editor's rows are made again.
    var leftWindow: () -> Void = {}

    override class var cellClass: AnyClass? {
        get { Cell.self }
        set {}
    }

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        addSubview(badge)
        chevron.toolTip = "Pick values"
        addSubview(chevron)
        // As its typing ends, macOS 27 draws the whole line of tokens for a moment, past the field's end.
        if #available(macOS 14, *) { clipsToBounds = true }
    }

    override func layout() {
        super.layout()
        chevron.frame = KeyPathField.chevronFrame(in: bounds)
        raiseOverlays()
    }

    /// AppKit added a view, such as the one macOS 13 draws the tokens with while the values' picker has the focus.
    /// The overlays go above it, and it's clipped to its frame, which ends before the chevron, as it draws past it.
    ///
    /// - Parameter subview: The view added.
    override func didAddSubview(_ subview: NSView) {
        super.didAddSubview(subview)
        guard subview !== badge, subview !== chevron else { return }
        subview.layer?.masksToBounds = true
        raiseOverlays()
    }

    /// A click on the chevron goes to it, whatever AppKit has put above it since, such as the view that draws the
    /// tokens as the window opens.
    ///
    /// - Parameter point: A point in the superview.
    /// - Returns: The chevron, or the view the field would give.
    override func hitTest(_ point: NSPoint) -> NSView? {
        let local = convert(point, from: superview)
        return !chevron.isHidden && chevron.frame.contains(local) ? chevron : super.hitTest(point)
    }

    /// Put the badge, then the chevron, above the view that draws the tokens, which AppKit adds after the field is
    /// made.
    private func raiseOverlays() {
        guard subviews.suffix(2) != [badge, chevron] else { return }
        addSubview(badge, positioned: .above, relativeTo: nil)
        addSubview(chevron, positioned: .above, relativeTo: nil)
    }

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        if window == nil { leftWindow() }
    }

    /// The chevron was clicked.
    @objc private func clickedChevron() {
        chevronClicked()
    }

    /// Click the chevron, as a test does.
    func clickChevron() {
        chevron.performClick(nil)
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

    /// The field takes the focus. AppKit puts the view it's typed in above the field's own, so the chevron goes above
    /// that.
    ///
    /// - Returns: Whether it took the focus.
    override func becomeFirstResponder() -> Bool {
        let became = super.becomeFirstResponder()
        updateBadge()
        updateBadgeOnceTrackingEnds()
        raiseOverlays()
        return became
    }

    override func textDidEndEditing(_ notification: Notification) {
        super.textDidEndEditing(notification)
        updateBadge()
        updateBadgeOnceTrackingEnds()
    }

    /// Whether the set's values are being typed: its editor has the window's focus. On macOS 13 `currentEditor()` also
    /// returns the field's own editor while the values' picker has the focus, which doesn't count.
    var isTyping: Bool {
        guard let editor = currentEditor() else { return false }
        return window?.firstResponder === editor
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

    /// Update the badge again once the run loop is back in its default mode. A click on the field gives it the focus,
    /// ends its typing and starts it again while the mouse is tracked, with nothing to say the typing started.
    private func updateBadgeOnceTrackingEnds() {
        RunLoop.main.perform(inModes: [.default]) { [weak self] in self?.updateBadge() }
    }

    /// Show the badge when tokens don't fit, over the end of the field's inside, from the last token that fits whole.
    /// It reaches under the chevron too, since macOS 27 draws the whole line of tokens there while the window isn't
    /// key. AppKit adds the view that draws the tokens after the field is made, so the badge moves above it each
    /// time.
    private func updateBadge() {
        guard let cell else { return }
        var inside = cell.drawingRect(forBounds: bounds)
        inside.origin.x += Self.leadingPadding
        inside.size.width -= Self.leadingPadding
        let widths = isTyping ? [] : tokenWidths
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
        let chevronEnd = KeyPathField.chevronFrame(in: bounds).maxX
        badge.trailing = chevronEnd - inside.maxX
        badge.frame = NSRect(x: end, y: inside.minY, width: max(chevronEnd - end, 0), height: inside.height)
        badge.isHidden = false
        raiseOverlays()
    }

    /// The field's cell, which draws and edits its tokens clear of the chevron.
    final class Cell: NSTokenFieldCell {
        override func drawingRect(forBounds rect: NSRect) -> NSRect {
            KeyPathField.clearOfChevron(super.drawingRect(forBounds: rect))
        }
    }

    /// The text container's padding before the first token.
    private static let leadingPadding: CGFloat = 2

    /// Is the badge showing, above the view that draws the tokens? The chevron isn't counted, since it's beside the
    /// tokens.
    var badgeIsOnTop: Bool {
        !badge.isHidden && subviews.last { $0 !== chevron } === badge
    }

    /// Does the showing badge reach under the chevron, and its count stay clear of it?
    var badgeCoversChevron: Bool {
        !badge.isHidden && badge.frame.maxX >= chevron.frame.maxX - 1 && badge.trailing >= chevron.frame.width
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
    /// The room at its end that the chevron is over, which the count stays clear of.
    var trailing: CGFloat = 0 {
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
        let pill = NSRect(x: bounds.maxX - trailing - size.width - 2 * Self.padding.width,
                          y: bounds.midY - size.height / 2 - Self.padding.height,
                          width: size.width + 2 * Self.padding.width, height: size.height + 2 * Self.padding.height)
        NSColor.quaternaryLabelColor.setFill()
        NSBezierPath(roundedRect: pill, xRadius: pill.height / 2, yRadius: pill.height / 2).fill()
        text.draw(at: NSPoint(x: pill.minX + Self.padding.width, y: pill.minY + Self.padding.height))
    }
}
