//
//  SymbolPicker.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 10/26/26.
//

import SwiftUI
import SutroESFramework


// MARK: - Symbol picker
/// An indicator's color and symbol, as the popover from the editor's symbol tile shows them: a row of color swatches,
/// then a grid of SF Symbols to choose from. Its search field filters them by name. Other... takes any symbol's name.
/// Choosing a symbol closes the popover, and a color doesn't.
struct SymbolPicker: View {
    @Binding var indicator: Indicator
    /// Closes the popover.
    let close: () -> Void
    @State private var query = ""
    /// The name typed under Other...
    @State private var other = ""

    var body: some View {
        let words = query.lowercased().split(whereSeparator: \.isWhitespace)
        let shown = Self.names.filter { name in words.allSatisfy { name.contains($0) } }
        let typed = other.trimmingCharacters(in: .whitespaces)
        let found = SymbolStandIn.exists(typed)
        VStack(alignment: .leading, spacing: 10) {
            Text("Symbol and Color").font(.headline)
            ColorSwatches(selection: $indicator.color)
            TextField("Search", text: $query, prompt: Text("Search symbols")).textFieldStyle(.roundedBorder)
            ScrollView {
                LazyVGrid(columns: Array(repeating: GridItem(.fixed(32), spacing: 4), count: 9), spacing: 4) {
                    ForEach(shown, id: \.self) { name in
                        Button { choose(name) } label: {
                            Image(systemName: name).font(.title3).frame(width: 32, height: 32)
                                .background(name == indicator.symbol ? Color.accentColor.opacity(0.25) : .clear,
                                            in: RoundedRectangle(cornerRadius: 6))
                        }
                        .buttonStyle(.plain).help(name).accessibilityLabel(name)
                    }
                }
            }
            .frame(height: 220)
            if shown.isEmpty { Text("No symbol matches.").foregroundStyle(.secondary) }
            Divider()
            HStack(spacing: 8) {
                TextField("Other…", text: $other, prompt: Text("Other symbol name")).textFieldStyle(.roundedBorder)
                    .font(.body.monospaced()).onSubmit { if found { choose(typed) } }
                Image(systemName: found ? typed : SymbolStandIn.unknown).frame(width: 20)
                    .foregroundStyle(found ? .primary : .secondary)
                Button("Use") { choose(typed) }.disabled(!found)
            }
            if !other.isEmpty && !found {
                Text("No SF Symbol has that name.").font(.caption).foregroundStyle(.red)
            }
        }
        .padding(12)
        .frame(width: 340)
    }

    /// - Parameter name: The symbol chosen, which closes the popover.
    private func choose(_ name: String) {
        indicator.symbol = name
        close()
    }

    /// The symbols the grid offers: every SF Symbol on this Mac, in the SF Symbols app's order. There's no public way
    /// to list them, so this reads the list macOS keeps in CoreGlyphs. If it can't be read, the grid is empty and
    /// Other... still takes any name.
    static let names: [String] = {
        guard let url = Bundle(path: "/System/Library/CoreServices/CoreGlyphs.bundle")?
                .url(forResource: "symbol_order", withExtension: "plist"),
              let data = try? Data(contentsOf: url),
              let all = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String] else {
            return []
        }
        return all.filter { !localizedVariants.contains(String($0.split(separator: ".").last ?? "")) }
    }()

    /// The last component of a symbol's localized variants, such as `character.ar`. The grid offers the plain symbol.
    private static let localizedVariants: Set = ["ar", "bn", "el", "gu", "he", "hi", "ja", "kn", "ko", "ml", "mni",
                                                 "mr", "or", "pa", "ru", "sat", "si", "ta", "te", "th", "zh"]
}


// MARK: - Color swatches
/// An indicator's colors as a row of swatches, the selected one ringed. Black and primary nearly vanish on a dark form,
/// so they're offered only to an indicator that had one as the row first showed, at the end with an outline.
struct ColorSwatches: View {
    @Binding var selection: Indicator.Color
    /// The color as the row first showed, kept while the row shows even after another is picked.
    @State private var kept: Indicator.Color

    /// - Parameter selection: The color it sets.
    init(selection: Binding<Indicator.Color>) {
        _selection = selection
        _kept = State(initialValue: selection.wrappedValue)
    }

    var body: some View {
        HStack(spacing: 8) {
            ForEach(Indicator.Color.swatches(keeping: kept), id: \.self) { color in
                let name = color.rawValue.capitalized
                Button { selection = color } label: {
                    Circle().fill(color.swiftUI).frame(width: 20, height: 20)
                        .overlay {
                            if !Indicator.Color.swatches.contains(color) { Circle().strokeBorder(.secondary) }
                        }
                        .overlay {
                            if color == selection { Circle().strokeBorder(Color.primary, lineWidth: 2).padding(-3) }
                        }
                }
                .buttonStyle(.plain)
                .help(name)
                .accessibilityLabel(name)
                .accessibilityAddTraits(color == selection ? .isSelected : [])
            }
        }
        .padding(3)
    }
}
