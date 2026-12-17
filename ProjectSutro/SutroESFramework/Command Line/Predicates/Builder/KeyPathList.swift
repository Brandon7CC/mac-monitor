//
//  KeyPathList.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/10/26.
//

import AppKit


// MARK: - Key path list
/// The key paths a key field offers, in a list below the field. It's as wide as its longest key path as it opens, up
/// to a limit, and keeps that width while it shows, with what each holds beside it, in the sections
/// ``KeyPathChoices`` makes. Each key path's start, which names where it is, is gray, and a key whose values the
/// value picker lists says how many in place of what it holds. Section titles scroll with the lines. It opens with
/// the selected key path a third of the way down. It's a panel that never takes the keyboard, so the field keeps
/// typing while it shows: Up and Down Arrow move through it, Return picks, and Escape closes it. A click picks too.
/// Its selection is drawn in the accent color, as a menu's is, and VoiceOver says each key path selected. It closes
/// when its window stops being key or the field scrolls.
final class KeyPathList: NSObject {
    /// One line of the list.
    enum Line {
        case title(String)
        case keyPath(KeyPathChoices.Choice)

        /// The key path it offers, or `nil` for a title.
        var choice: KeyPathChoices.Choice? {
            if case .keyPath(let choice) = self { return choice }
            return nil
        }
    }

    /// Told the key path picked.
    var picked: (String) -> Void = { _ in }
    /// Is it showing?
    var isShown: Bool { panel?.isVisible ?? false }
    private(set) var lines: [Line] = []
    /// The event whose keys the lines show without their start, or `nil`.
    private(set) var shortenedEvent: String?
    private var panel: NSPanel?
    /// The list's table. Internal so tests can read its lines.
    let table = ListTable()
    /// The width it opened at, kept until it closes.
    private var openWidth: CGFloat?
    /// What closes the list once it shows: its window resigning key, and the field's scroll view scrolling.
    private var observers: [NSObjectProtocol] = []
    /// How tall a line is, and the most lines shown before it scrolls.
    static let lineHeight: CGFloat = 20, visibleLines = 14
    /// The widest the list gets, and the width of the column that says what a key path holds.
    static let maxWidth: CGFloat = 620, kindWidth: CGFloat = 80
    /// The room kept after what a key path holds, so the overlay scroller doesn't cover it.
    static let scrollerInset = NSScroller.scrollerWidth(for: .regular, scrollerStyle: .overlay)
    static let font = NSFont.systemFont(ofSize: NSFont.systemFontSize)

    override init() {
        super.init()
        for (identifier, width) in [("path", 200.0), ("kind", Self.kindWidth + Self.scrollerInset)] {
            let column = NSTableColumn(identifier: .init(identifier))
            column.width = width
            column.resizingMask = identifier == "path" ? .autoresizingMask : []
            table.addTableColumn(column)
        }
        table.headerView = nil
        table.floatsGroupRows = false
        table.rowHeight = Self.lineHeight
        table.intercellSpacing = NSSize(width: 6, height: 0)
        table.backgroundColor = .clear
        table.columnAutoresizingStyle = .firstColumnOnlyAutoresizingStyle
        table.refusesFirstResponder = true
        table.style = .plain
        table.dataSource = self
        table.delegate = self
        table.target = self
        table.action = #selector(clicked)
    }

    /// Show the list below a field, or update it while it shows.
    ///
    /// - Parameters:
    ///   - sections: What it lists.
    ///   - field: The field it's below.
    ///   - selected: The key path to select and scroll to, or `nil` for the first one.
    ///   - event: The event whose keys the lines show without their start (``PredicateEvent/shortKey(_:event:)``), or
    ///     `nil` for every line whole.
    func show(_ sections: [KeyPathChoices.Section], below field: NSView, selecting selected: String?,
              shortening event: String? = nil) {
        shortenedEvent = event
        lines = sections.flatMap { [Line.title($0.title)] + $0.choices.map(Line.keyPath) }
        guard let window = field.window, !lines.isEmpty else { return hide() }
        let opening = !isShown
        table.reloadData()
        let panel = self.panel ?? makePanel()
        let fieldRect = window.convertToScreen(field.convert(field.bounds, to: nil))
        let width = (opening ? nil : openWidth) ?? width(least: fieldRect.width)
        openWidth = width
        let size = NSSize(width: width, height: CGFloat(min(lines.count, Self.visibleLines)) * Self.lineHeight + 8)
        var origin = NSPoint(x: fieldRect.minX, y: fieldRect.minY - size.height - 2)
        if let screen = window.screen?.visibleFrame {
            origin.x = min(max(origin.x, screen.minX), screen.maxX - size.width)
            if origin.y < screen.minY { origin.y = fieldRect.maxY + 2 }
        }
        panel.setFrame(NSRect(origin: origin, size: size), display: true)
        if panel.parent !== window {
            panel.parent?.removeChildWindow(panel)
            window.addChildWindow(panel, ordered: .above)
            observe(window: window, field: field)
        }
        panel.orderFront(nil)
        let row = selected.flatMap { path in lines.firstIndex { ($0.choice?.path ?? "") == path } }
            ?? lines.firstIndex { $0.choice != nil }
        select(row)
        if opening, let row { scroll(toAThird: row) }
    }

    /// Scroll so a line sits about a third of the way down, with the lines before it for context.
    ///
    /// - Parameter row: The line.
    private func scroll(toAThird row: Int) {
        guard let scroll = table.enclosingScrollView else { return }
        panel?.contentView?.layoutSubtreeIfNeeded()
        let clip = scroll.contentView
        let lead = CGFloat(Self.visibleLines / 3) * Self.lineHeight
        let bottom = max(table.frame.height - clip.bounds.height, 0)
        clip.scroll(to: NSPoint(x: 0, y: min(max(table.rect(ofRow: row).minY - lead, 0), bottom)))
        scroll.reflectScrolledClipView(clip)
    }

    /// The width it opened at, while it shows.
    var shownWidth: CGFloat? { isShown ? openWidth : nil }

    /// Close the list.
    func hide() {
        observers.forEach(NotificationCenter.default.removeObserver)
        observers = []
        openWidth = nil
        guard let panel else { return }
        panel.parent?.removeChildWindow(panel)
        panel.orderOut(nil)
    }

    /// Move the selection to the next or previous key path, past the titles.
    ///
    /// - Parameter step: 1 for down, -1 for up.
    func move(by step: Int) {
        var row = table.selectedRow
        repeat { row += step } while lines.indices.contains(row) && lines[row].choice == nil
        if lines.indices.contains(row) { select(row) }
    }

    /// Pick the selected key path, and close the list.
    ///
    /// - Returns: Was one selected?
    @discardableResult
    func pickSelected() -> Bool {
        guard lines.indices.contains(table.selectedRow), let choice = lines[table.selectedRow].choice else {
            return false
        }
        hide()
        picked(choice.path)
        return true
    }

    @objc private func clicked() {
        guard lines.indices.contains(table.clickedRow), lines[table.clickedRow].choice != nil else { return }
        select(table.clickedRow)
        pickSelected()
    }

    /// - Parameter row: A line to select and scroll to, or `nil` for none. VoiceOver says its key path.
    private func select(_ row: Int?) {
        guard let row else { return table.deselectAll(nil) }
        table.selectRowIndexes([row], byExtendingSelection: false)
        table.scrollRowToVisible(row)
        guard let choice = lines[row].choice else { return }
        NSAccessibility.post(element: NSApp as Any, notification: .announcementRequested, userInfo: [
            .announcement: "\(choice.path), \(choice.values > 0 ? "\(choice.values) values" : choice.kind)",
            .priority: NSAccessibilityPriorityLevel.high.rawValue,
        ])
    }

    /// - Parameter least: The field's width.
    /// - Returns: The list's width: its longest key path and what it holds, at least the field's and at most
    ///   ``maxWidth``.
    private func width(least: CGFloat) -> CGFloat {
        let attributes: [NSAttributedString.Key: Any] = [.font: Self.font]
        let event = shortenedEvent
        let longest = lines.lazy.compactMap(\.choice)
            .map { (PredicateEvent.shortKey($0.path, event: event) as NSString)
                .size(withAttributes: attributes).width }.max() ?? 0
        return min(max(longest + Self.kindWidth + Self.scrollerInset + 48, least), Self.maxWidth)
    }

    /// - Returns: The panel, borderless, over a menu's material, with the table in a scroll view.
    private func makePanel() -> NSPanel {
        let panel = NSPanel(contentRect: .zero, styleMask: [.borderless, .nonactivatingPanel], backing: .buffered,
                            defer: true)
        panel.isReleasedWhenClosed = false
        panel.isOpaque = false
        panel.backgroundColor = .clear
        panel.hasShadow = true
        let material = NSVisualEffectView()
        material.material = .menu
        material.state = .active
        material.wantsLayer = true
        material.layer?.cornerRadius = 6
        material.layer?.masksToBounds = true
        let scroll = NSScrollView()
        scroll.documentView = table
        scroll.hasVerticalScroller = true
        scroll.autohidesScrollers = true
        scroll.drawsBackground = false
        scroll.translatesAutoresizingMaskIntoConstraints = false
        material.addSubview(scroll)
        NSLayoutConstraint.activate([
            scroll.leadingAnchor.constraint(equalTo: material.leadingAnchor),
            scroll.trailingAnchor.constraint(equalTo: material.trailingAnchor),
            scroll.topAnchor.constraint(equalTo: material.topAnchor, constant: 4),
            scroll.bottomAnchor.constraint(equalTo: material.bottomAnchor, constant: -4),
        ])
        panel.contentView = material
        self.panel = panel
        return panel
    }

    /// Close the list when its window stops being key, or when the field's scroll view scrolls.
    ///
    /// - Parameters:
    ///   - window: The field's window.
    ///   - field: The field.
    private func observe(window: NSWindow, field: NSView) {
        let center = NotificationCenter.default
        observers.append(center.addObserver(forName: NSWindow.didResignKeyNotification, object: window,
                                            queue: .main) { [weak self] _ in self?.hide() })
        var view = field.superview
        while let current = view {
            if let clip = (current as? NSScrollView)?.contentView {
                clip.postsBoundsChangedNotifications = true
                observers.append(center.addObserver(forName: NSView.boundsDidChangeNotification, object: clip,
                                                    queue: .main) { [weak self] _ in self?.hide() })
            }
            view = current.superview
        }
    }
}


// MARK: - Table
/// The list's table, which takes the first click of a panel that never becomes key.
final class ListTable: NSTableView {
    override func acceptsFirstMouse(for event: NSEvent?) -> Bool {
        true
    }
}

/// A row of the list drawn as if its panel were key, so the selection is the accent color.
final class EmphasizedRowView: NSTableRowView {
    override var isEmphasized: Bool {
        get { true }
        set {}
    }
}
