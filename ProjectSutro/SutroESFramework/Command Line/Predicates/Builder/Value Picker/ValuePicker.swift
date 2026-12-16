//
//  ValuePicker.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/15/26.
//

import AppKit


// MARK: - Value picker
/// A set row's value picker, in a popover under the row's values: a search field, the values in sections
/// (``ValuePickerModel``) with a checkbox each, and a bar and a count beside each value the trace has. A group is a
/// line whose checkbox is mixed when the set has some of its values, with its values under it. Return in the search
/// field adds what's typed, and Paste List adds the clipboard's lines. A fitting collection can take the set's place.
/// Each change is written to the row as it's made.
final class ValuePicker: NSViewController {
    private(set) var model: ValuePickerModel
    /// The collections the row can use instead, with their titles and sizes.
    private let collections: [(name: String, title: String, count: Int)]
    /// Loads the trace's values, or `nil` with no trace to read.
    private let seen: ((String) async -> [SeenValues.Value]?)?
    /// Called with the set's values after each change.
    var changed: ([String]) -> Void = { _ in }
    /// Called with a collection's name once one is picked.
    var pickedCollection: (String) -> Void = { _ in }
    /// Closes the picker.
    var close: () -> Void = {}

    let searchField = NSSearchField()
    let outline = ValuePickerOutline()
    /// What the set holds, or why what was typed wasn't added.
    let status = NSTextField(labelWithString: "")
    /// Says why the list is empty, over it.
    let emptyNote = NSTextField(wrappingLabelWithString: "")
    private let collectionButton = NSPopUpButton(frame: .zero, pullsDown: true)
    /// The lines shown, each group's values its children.
    private(set) var items: [ValuePickerItem] = []
    /// The groups whose values show, by name.
    private var expanded: Set<String> = []
    private var loading: Task<Void, Never>?

    /// - Parameters:
    ///   - model: The row's key path and values.
    ///   - collections: The collections that fit the key path, or none when the row can't use one.
    ///   - seen: Loads the trace's values, or `nil`.
    init(model: ValuePickerModel, collections: [(name: String, title: String, count: Int)],
         seen: ((String) async -> [SeenValues.Value]?)?) {
        (self.model, self.collections, self.seen) = (model, collections, seen)
        super.init(nibName: nil, bundle: nil)
        expanded = Set(model.groups.filter { model.state(of: $0) == .some }.map(\.name))
    }

    required init?(coder: NSCoder) {
        nil
    }

    deinit {
        loading?.cancel()
    }

    override func loadView() {
        searchField.placeholderString = model.takesNumbersOnly ? "Search, or type a number and press Return"
            : "Search, or type a value and press Return"
        searchField.delegate = self
        searchField.sendsSearchStringImmediately = true
        let scroll = NSScrollView()
        scroll.documentView = outline
        scroll.hasVerticalScroller = true
        scroll.autohidesScrollers = true
        scroll.drawsBackground = false
        outline.configure(target: self, action: #selector(clickedLine))
        outline.dataSource = self
        outline.delegate = self
        outline.toggleSelected = { [weak self] in self?.toggleSelectedLine() }
        status.textColor = .secondaryLabelColor
        status.font = .systemFont(ofSize: NSFont.smallSystemFontSize)
        status.lineBreakMode = .byTruncatingTail
        status.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        status.setContentHuggingPriority(.defaultLow, for: .horizontal)
        let footer = NSStackView(views: [status, collectionButton, button("Paste List", #selector(pasteList)),
                                         button("Done", #selector(done))])
        footer.spacing = 8
        fillCollectionButton()
        let stack = NSStackView(views: [searchField, scroll, footer])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 8
        stack.edgeInsets = NSEdgeInsets(top: 10, left: 10, bottom: 10, right: 10)
        for view in [searchField, scroll, footer] {
            view.widthAnchor.constraint(equalTo: stack.widthAnchor, constant: -20).isActive = true
        }
        scroll.heightAnchor.constraint(greaterThanOrEqualToConstant: 160).isActive = true
        // Over the list, not in it: the scroll view lays out its own subviews.
        emptyNote.textColor = .secondaryLabelColor
        emptyNote.alignment = .center
        emptyNote.preferredMaxLayoutWidth = 360
        emptyNote.translatesAutoresizingMaskIntoConstraints = false
        stack.addSubview(emptyNote)
        emptyNote.centerXAnchor.constraint(equalTo: scroll.centerXAnchor).isActive = true
        emptyNote.centerYAnchor.constraint(equalTo: scroll.centerYAnchor).isActive = true
        view = stack
        preferredContentSize = NSSize(width: 440, height: 400)
        reload()
    }

    override func viewDidAppear() {
        super.viewDidAppear()
        view.window?.makeFirstResponder(searchField)
        guard loading == nil, let seen else { return }
        let keyPath = model.keyPath
        loading = Task { @MainActor [weak self] in
            let values = await seen(keyPath)
            guard let self, !Task.isCancelled, let values, !values.isEmpty else { return }
            model.seen = values
            reload()
        }
    }

    /// - Parameters:
    ///   - title: The button's title.
    ///   - action: What it does.
    /// - Returns: A small push button in the footer.
    private func button(_ title: String, _ action: Selector) -> NSButton {
        let button = NSButton(title: title, target: self, action: action)
        button.controlSize = .small
        button.font = .systemFont(ofSize: NSFont.smallSystemFontSize)
        return button
    }

    /// Fill the collections' menu, hidden when none fits.
    private func fillCollectionButton() {
        collectionButton.controlSize = .small
        collectionButton.font = .systemFont(ofSize: NSFont.smallSystemFontSize)
        collectionButton.isHidden = collections.isEmpty
        collectionButton.addItem(withTitle: "Use a Collection")
        for collection in collections {
            let item = NSMenuItem(title: "$\(collection.name)", action: #selector(choseCollection(_:)),
                                  keyEquivalent: "")
            item.target = self
            item.representedObject = collection.name
            item.toolTip = "\(collection.title), \(collection.count) \(collection.count == 1 ? "entry" : "entries")."
                + " It takes the place of the values typed here."
            collectionButton.menu?.addItem(item)
        }
    }

    // MARK: Showing
    /// Show the model's lines again, after the search changed or the trace's values came. Groups open as they were,
    /// and every group a search finds values in opens.
    func reload() {
        items = model.lines.map { line in
            guard case .group(let group) = line else { return ValuePickerItem(line) }
            return ValuePickerItem(line, children: model.children(of: group).map { ValuePickerItem(.value($0)) })
        }
        outline.reloadData()
        let searching = !model.filter.isEmpty
        for item in items {
            if case .group(let group) = item.line, searching || expanded.contains(group.name) {
                outline.expandItem(item)
            }
        }
        emptyNote.stringValue = model.emptyNote ?? ""
        emptyNote.isHidden = model.emptyNote == nil
        showCount()
    }

    /// Show every line's checkbox and the sections' counts as the set is now. The lines stay where they are. A
    /// section's title spans the outline, so its view is shown again directly.
    private func refresh() {
        let rows = IndexSet(integersIn: 0..<outline.numberOfRows)
        outline.reloadData(forRowIndexes: rows, columnIndexes: IndexSet(integer: 0))
        for row in rows {
            guard let item = outline.item(atRow: row) as? ValuePickerItem, case .section = item.line,
                  let view = outline.view(atColumn: 0, row: row, makeIfNecessary: false) as? SectionLineView
            else { continue }
            show(item, in: view)
        }
        showCount()
    }

    /// Show a section's title, with the set's size as it is now where the section counts.
    ///
    /// - Parameters:
    ///   - item: The section's line.
    ///   - view: Its view.
    func show(_ item: ValuePickerItem, in view: SectionLineView) {
        guard case .section(let title, let count) = item.line else { return }
        view.show(title, count: count == nil ? nil : model.members.count)
    }

    /// Say how many values the set has, or a note in red.
    ///
    /// - Parameter note: Why what was typed or pasted wasn't all added, or `nil`.
    private func showCount(_ note: String? = nil) {
        status.textColor = note == nil ? .secondaryLabelColor : .systemRed
        status.stringValue = note ?? "\(model.members.count) in this set"
    }

    // MARK: Picking
    /// Change the set and tell the row.
    ///
    /// - Parameter change: The change.
    private func edit(_ change: (inout ValuePickerModel) -> Void) {
        change(&model)
        changed(model.members)
        refresh()
    }

    /// A line clicked: a value is picked or put back, and a group opens or closes.
    @objc private func clickedLine() {
        let row = outline.clickedRow
        guard row >= 0, let item = outline.item(atRow: row) as? ValuePickerItem else { return }
        switch item.line {
        case .value(let value): edit { $0.toggle(value) }
        case .group: outline.isItemExpanded(item) ? outline.collapseItem(item) : outline.expandItem(item)
        case .section: break
        }
    }

    /// Space on the selected line: pick a value or put it back, or add or remove a group's values.
    private func toggleSelectedLine() {
        guard let item = outline.item(atRow: outline.selectedRow) as? ValuePickerItem else { return }
        toggle(item)
    }

    /// A line's checkbox clicked.
    ///
    /// - Parameter sender: The checkbox.
    @objc func clickedCheckbox(_ sender: NSButton) {
        guard let item = outline.item(atRow: outline.row(for: sender)) as? ValuePickerItem else { return }
        toggle(item)
    }

    /// Pick a value or put it back, or add or remove a group's values.
    ///
    /// - Parameter item: A value's or a group's line.
    func toggle(_ item: ValuePickerItem) {
        switch item.line {
        case .value(let value): edit { $0.toggle(value) }
        case .group(let group): edit { $0.toggle(group) }
        case .section: break
        }
    }

    /// Add what the search field holds, and clear it. A key that holds numbers takes only a number.
    private func addTyped() {
        let typed = searchField.stringValue
        guard !typed.trimmingCharacters(in: .whitespaces).isEmpty else { return }
        var result: (added: Int, refused: [String]) = (0, [])
        change { result = $0.add(typed) }
        guard result.refused.isEmpty else {
            NSSound.beep()
            return showCount("Not a number: \(result.refused[0])")
        }
        searchField.stringValue = ""
        model.filter = ""
        reload()
    }

    /// Add the clipboard's lines.
    @objc private func pasteList() {
        guard let text = NSPasteboard.general.string(forType: .string) else { return NSSound.beep() }
        var result: (added: Int, refused: [String]) = (0, [])
        change { result = $0.add(text) }
        reload()
        if !result.refused.isEmpty {
            showCount("\(result.added) added. Not numbers: \(result.refused.joined(separator: ", "))")
        }
    }

    /// Change the set, then tell the row when it changed, without showing it again.
    ///
    /// - Parameter body: The change.
    private func change(_ body: (inout ValuePickerModel) -> Void) {
        let before = model.members
        body(&model)
        if model.members != before { changed(model.members) }
    }

    /// A collection picked from the menu.
    ///
    /// - Parameter sender: Its menu item.
    @objc private func choseCollection(_ sender: NSMenuItem) {
        guard let name = sender.representedObject as? String else { return }
        pickedCollection(name)
        close()
    }

    /// Done was clicked.
    @objc private func done() {
        close()
    }

    /// A group opened or closed by its line or its triangle, which a search keeps until it changes.
    ///
    /// - Parameters:
    ///   - item: The group's line.
    ///   - isExpanded: Is it open now?
    func groupToggled(_ item: ValuePickerItem, isExpanded: Bool) {
        guard case .group(let group) = item.line, model.filter.isEmpty else { return }
        if isExpanded { expanded.insert(group.name) } else { expanded.remove(group.name) }
    }
}


// MARK: - Search field
extension ValuePicker: NSSearchFieldDelegate {
    /// The search changed: only values that contain it show.
    func controlTextDidChange(_ notification: Notification) {
        model.filter = searchField.stringValue
        reload()
    }

    /// Return adds what's typed, and Down Arrow moves to the first line that can be picked.
    func control(_ control: NSControl, textView: NSTextView, doCommandBy selector: Selector) -> Bool {
        switch selector {
        case #selector(NSResponder.insertNewline(_:)):
            addTyped()
            return true
        case #selector(NSResponder.moveDown(_:)):
            let rows = 0..<outline.numberOfRows
            guard let first = rows.first(where: { outline.isSelectable($0) }) else { return false }
            view.window?.makeFirstResponder(outline)
            outline.selectRowIndexes(IndexSet(integer: first), byExtendingSelection: false)
            return true
        default:
            return false
        }
    }
}
