//
//  IndicatorTemplateGrid.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/11/26.
//

import SwiftUI
import SutroESFramework


// MARK: - Template grid
/// The New Indicator sheet's Template tab: a blank rule of each kind, then common shapes filled in, each a card in a
/// grid of three. Clicking a card picks it, and double-clicking chooses it. A card of a kind the Security Extension
/// doesn't run is dimmed and says why, and double-clicking it does nothing.
struct IndicatorTemplateGrid: View {
    /// The card picked, or `nil` while a copy is picked instead.
    @Binding var selection: IndicatorTemplate?
    /// Why a template can't be chosen, or `nil` when it can.
    let blocker: (IndicatorTemplate) -> String?
    /// Chooses a template at once, as Choose would.
    let choose: (IndicatorTemplate) -> Void

    private let columns = Array(repeating: GridItem(.flexible(), spacing: 12, alignment: .top), count: 3)

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 10) {
                heading("Blank", "Write the rule yourself.")
                LazyVGrid(columns: columns, spacing: 12) {
                    ForEach(IndicatorTemplate.blanks) { card($0) }
                }
                heading("Common Shapes", "Filled in, with the parts to change picked out.").padding(.top, 8)
                LazyVGrid(columns: columns, spacing: 12) {
                    ForEach(IndicatorTemplate.shapes) { card($0) }
                }
            }
            .padding(2)
        }
    }

    /// - Parameters:
    ///   - title: The group's name.
    ///   - caption: What its cards are.
    /// - Returns: A group's heading, its name then its caption on one line.
    private func heading(_ title: String, _ caption: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            Text(title).font(.headline)
            Text(caption).foregroundStyle(.secondary)
        }
    }

    /// - Parameter template: A template.
    /// - Returns: Its card: a blank's symbol beside its title and line, or a shape's tinted tile above them with the
    ///   kind of its rule. An accent border marks the card picked.
    private func card(_ template: IndicatorTemplate) -> some View {
        let isSelected = selection == template
        let reason = blocker(template)
        return Group {
            if template.isBlank {
                HStack(alignment: .top, spacing: 10) {
                    Image(systemName: template.symbol).font(.title2).foregroundStyle(.secondary).frame(width: 28)
                    text(template)
                }
            } else {
                VStack(alignment: .leading, spacing: 8) {
                    tile(template)
                    text(template)
                    Spacer(minLength: 0)
                    Label(template.kind.title, systemImage: IndicatorTemplate.symbol(for: template.kind))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .opacity(reason == nil ? 1 : 0.5)
        .padding(12)
        .frame(maxWidth: .infinity, minHeight: template.isBlank ? 64 : 150, alignment: .topLeading)
        .background(RoundedRectangle(cornerRadius: 10).fill(.quaternary.opacity(0.5)))
        .overlay {
            if isSelected { RoundedRectangle(cornerRadius: 10).strokeBorder(Color.accentColor, lineWidth: 2) }
        }
        .contentShape(RoundedRectangle(cornerRadius: 10))
        /// A click picks the card at once, without waiting to see if it's a double-click.
        .onTapGesture(count: 2) { if reason == nil { choose(template) } }
        .simultaneousGesture(TapGesture().onEnded { selection = template })
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(isSelected ? [.isButton, .isSelected] : .isButton)
        .accessibilityAction { selection = template }
        .help(reason ?? template.detail)
    }

    /// - Parameter template: A template.
    /// - Returns: Its title and its line.
    private func text(_ template: IndicatorTemplate) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(template.title).font(.body.weight(.semibold)).fixedSize(horizontal: false, vertical: true)
            Text(template.detail).font(.callout).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    /// - Parameter template: A shape.
    /// - Returns: Its symbol on a rounded tile tinted with its color, as the editor's header draws an indicator's.
    private func tile(_ template: IndicatorTemplate) -> some View {
        let tint = template.color.swiftUI
        return RoundedRectangle(cornerRadius: 8)
            .fill(tint.opacity(0.18))
            .frame(width: 34, height: 34)
            .overlay { Image(systemName: template.symbol).font(.system(size: 16)).foregroundStyle(tint) }
            .accessibilityHidden(true)
    }
}
