//
//  SettingsCatalog.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 11/8/26.
//

import SwiftUI


// MARK: - Catalog panes
/// A pane that lists things by class, as Subscriptions lists events and Indicators lists indicators: the search field
/// over a list of the classes in a rounded box, 250 points wide, beside a grouped `Form` of the classes' sections,
/// which scrolls on its own. The list picks a class as System Settings > Notifications picks an app, with the
/// system's selection and arrow keys.
struct SettingsCatalog<Selection: Hashable, Classes: View, Sections: View>: View {
    @Binding var query: String
    /// The search field's placeholder.
    let prompt: String
    /// The class picked in the list, by its row's tag, or `nil` for none, as while a search runs.
    @Binding var selection: Selection?
    /// What the sections say when there are none, or `nil` while there are.
    let empty: String?
    /// An item to scroll the sections to, by its row's `id`, which is cleared once they have.
    var reveal: Binding<AnyHashable?> = .constant(nil)
    /// The list's rows (``SettingsClassRow``), each tagged with its selection, in a ``SettingsClassGroup`` for each
    /// group.
    @ViewBuilder let classes: Classes
    /// The form's sections (``SettingsClassSection``, or any `Section`). The empty text comes after them, so a
    /// section that's always first, such as an offer, stays first.
    @ViewBuilder let sections: Sections

    var body: some View {
        HStack(alignment: .top, spacing: 0) {
            VStack(spacing: 10) {
                SettingsSearchField(text: $query, prompt: prompt)
                List(selection: $selection) { classes.listRowSeparator(.hidden) }
                    .listStyle(.inset)
                    /// A divider's row is only as tall as its line needs.
                    .environment(\.defaultMinListRowHeight, 1)
                    .modifier(NoFocusRing())
                    .clipShape(RoundedRectangle(cornerRadius: Self.boxRadius))
                    .overlay(RoundedRectangle(cornerRadius: Self.boxRadius).strokeBorder(.separator))
            }
            .frame(width: 250)
            ScrollViewReader { proxy in
                Form {
                    sections
                    if let empty {
                        Section {
                            Text(empty).foregroundStyle(.secondary)
                                .frame(maxWidth: .infinity).padding(.vertical, 24)
                        }
                    }
                }
                .formStyle(.grouped)
                /// A grouped form keeps a margin around its sections, which the pane around it already has: its
                /// trailing one and most of its top one are taken back, so the sections line up with the pane's
                /// header and start beside the search field. Its leading one is the gap after the list.
                .padding(.trailing, -Self.formMargin)
                .padding(.top, -Self.paneSpacing)
                .onAppear { scroll(proxy) }
                .onChange(of: reveal.wrappedValue) { _ in scroll(proxy) }
            }
        }
    }

    /// The margin a grouped form keeps around its sections, in points. It's 20 on macOS 27 too.
    private static var formMargin: CGFloat { 20 }
    /// The space ``SettingsPage`` keeps above the catalog, in points.
    private static var paneSpacing: CGFloat { 14 }

    /// The list box's corner radius, in points: a grouped form section's beside it from macOS 26, and 10 before.
    private static var boxRadius: CGFloat {
        if #available(macOS 26, *) { return 12 }
        return 10
    }

    /// Scroll the sections to the item asked for, if any, once they're laid out for it, and forget it.
    ///
    /// - Parameter proxy: The sections' scroll proxy.
    private func scroll(_ proxy: ScrollViewProxy) {
        guard let id = reveal.wrappedValue else { return }
        DispatchQueue.main.async {
            withAnimation { proxy.scrollTo(id, anchor: .center) }
            reveal.wrappedValue = nil
        }
    }
}


// MARK: - Classes
/// A class in a catalog's list: its tile, its name, and its count. The list draws the selection.
struct SettingsClassRow: View {
    let title: String
    let symbol: String
    let tint: Color
    /// Is it the row for every class, whose name is bold?
    let isBold: Bool
    /// Its count, such as `3/5`, or how many a search finds.
    let count: String
    /// What its count's first number counts, as VoiceOver says it, such as "subscribed" in "3 of 5 subscribed".
    let unit: String

    var body: some View {
        HStack(spacing: 10) {
            SettingsRowIcon(symbol, tint)
            Text(title).fontWeight(isBold ? .semibold : .regular).lineLimit(1)
            Spacer(minLength: 4)
            Text(count).monospacedDigit().font(.callout).foregroundStyle(.secondary)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(title)
        .accessibilityValue(spokenCount)
    }

    /// Its count as VoiceOver says it: `3/5` as "3 of 5 on", rather than as a fraction or a date.
    private var spokenCount: String {
        let parts = count.split(separator: "/")
        return parts.count == 2 ? "\(parts[0]) of \(parts[1]) \(unit)" : count
    }
}


/// A group of a catalog's list, such as its row for every class: its rows, with a line before them unless it's the
/// first group. It's no `Section`, whose spacing in an inset list would leave a gap around the line.
struct SettingsClassGroup<Rows: View>: View {
    /// Does a line come before its rows? Every group after the first has one.
    var isDivided = true
    @ViewBuilder let rows: Rows

    var body: some View {
        if isDivided { SettingsClassDivider() }
        rows
    }
}


/// The line between groups of a catalog's list: an untagged row, which can't be picked, and which VoiceOver skips.
private struct SettingsClassDivider: View {
    var body: some View {
        if #available(macOS 14, *) {
            line.selectionDisabled()
        } else {
            line
        }
    }

    /// The line itself.
    private var line: some View { Divider().padding(.vertical, 4).accessibilityHidden(true) }
}


/// The catalog's list draws no focus ring from macOS 14, which its rounded box would clip. Its selection turns
/// from gray to the accent color while it has focus, which says as much.
private struct NoFocusRing: ViewModifier {
    /// The list, without a focus ring where the system can leave it out.
    /// - Parameter content: The view this modifies.
    /// - Returns: The view, with its focus effect disabled on macOS 14 and later, else as it is.
    func body(content: Content) -> some View {
        if #available(macOS 14, *) {
            content.focusEffectDisabled()
        } else {
            content
        }
    }
}


/// A class's section of a catalog's form: its header, then a row for each of its items, and any footer.
struct SettingsClassSection<Item: Identifiable, Row: View>: View {
    let header: SettingsClassHeader
    let items: [Item]
    /// What the section says under its items, or `nil`.
    var footer: String?
    /// An item's row, usually a ``SettingsItemRow``.
    @ViewBuilder let row: (Item) -> Row

    var body: some View {
        Section {
            ForEach(items) { row($0) }
        } header: {
            header
        } footer: {
            if let footer { Text(footer) }
        }
    }
}


/// A class's header: a row-sized tile, its name and any identity beside it, how many are on, and Turn All On or Off,
/// unless it has nothing to turn on or off.
struct SettingsClassHeader: View {
    let title: String
    /// An identity beside the name, such as an ATT&CK tactic's `TA0003`, or `nil`.
    var identifier: String?
    let symbol: String
    let tint: Color
    /// How many are on, such as "3 of 5 subscribed".
    let detail: String
    /// Is every one on, so the button turns them all off?
    var allOn = false
    /// May they be turned on or off?
    var canTurnAll = true
    /// Turns every one on, or off, or `nil` for a class whose items have no switch, which hides the button.
    var turnAll: ((Bool) -> Void)?

    var body: some View {
        HStack(alignment: .center, spacing: 8) {
            SettingsRowIcon(symbol, tint, size: 20)
            Text(title).font(.headline).foregroundStyle(.primary)
            if let identifier {
                Text(identifier).font(.caption.monospaced()).foregroundStyle(.secondary)
            }
            Spacer()
            Text(detail).font(.caption).foregroundStyle(.secondary).monospacedDigit()
            if let turnAll {
                Button(allOn ? "Turn All Off" : "Turn All On") { turnAll(!allOn) }
                    .controlSize(.small)
                    .accessibilityLabel("\(allOn ? "Turn All Off" : "Turn All On"), \(title)")
                    .disabled(!canTurnAll)
            }
        }
    }
}


// MARK: - Items
/// An item in a class's section: its symbol, in its class's color while it's on, its name and any badges, what more
/// there is to say under them, its accessories, then its switch, unless it has none, as a collection doesn't.
struct SettingsItemRow<Badges: View, Details: View, Accessory: View>: View {
    let title: String
    let symbol: String
    let tint: Color
    /// The switch's VoiceOver label, such as "Subscribe to Exec".
    var switchLabel = ""
    /// Its switch, or `nil` for an item with none, which is drawn as on.
    var isOn: Binding<Bool>?
    /// May the switch be used?
    var canSwitch = true
    /// What clicking the row's symbol, name or details does, or `nil` for nothing.
    var open: (() -> Void)?
    /// Beside the name, such as a severity.
    @ViewBuilder let badges: Badges
    /// Under the name.
    @ViewBuilder let details: Details
    /// Before the switch, such as a link to documentation.
    @ViewBuilder let accessory: Accessory

    var body: some View {
        HStack(spacing: 12) {
            HStack(spacing: 12) {
                SettingsRowIcon(symbol, isShownOn ? tint : Color(nsColor: .tertiaryLabelColor))
                VStack(alignment: .leading, spacing: 1) {
                    HStack(spacing: 6) {
                        Text(title).foregroundStyle(isShownOn ? .primary : .secondary)
                        badges
                    }
                    details
                }
                Spacer(minLength: 8)
            }
            .modifier(OpensOnClick(open: open))
            accessory
            if let isOn {
                Toggle(switchLabel, isOn: isOn).labelsHidden().toggleStyle(.switch)
                    .disabled(!canSwitch)
            }
        }
    }

    /// Is it drawn as on: its switch on, or it has none?
    private var isShownOn: Bool { isOn?.wrappedValue ?? true }
}


/// Clicking anywhere in the view opens its item, when there's something to open.
private struct OpensOnClick: ViewModifier {
    let open: (() -> Void)?

    /// The view, opening its item on a click when there's one to open.
    /// - Parameter content: The view this modifies.
    /// - Returns: The view, clickable as a whole when ``open`` is set, else as it is.
    func body(content: Content) -> some View {
        if let open {
            content.contentShape(Rectangle()).onTapGesture(perform: open)
        } else {
            content
        }
    }
}


/// A row's edit button: a gray pencil, quiet beside the row's switch, the same on every kind of row.
struct SettingsEditButton: View {
    /// What it edits, for its help and VoiceOver, such as an indicator's name.
    let name: String
    let edit: () -> Void

    var body: some View {
        Button(action: edit) { Image(systemName: "square.and.pencil") }
            .buttonStyle(.borderless)
            .foregroundStyle(.secondary)
            .help("Edit \(name)")
            .accessibilityLabel("Edit \(name)")
    }
}
