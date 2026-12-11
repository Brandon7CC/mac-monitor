//
//  IndicatorHeader.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/11/26.
//

import SwiftUI
import SutroESFramework


// MARK: - Header
/// The top of the indicator editor, above its form: the indicator's symbol on a tile in its color, which opens the
/// symbol and color popover (``SymbolPicker``), beside its name and its description. A new indicator's name field has
/// the focus as the editor opens. A note, such as where its look came from, can follow. All of it is the Mac's, so
/// none of it can be changed while the Mac's indicators can't.
struct IndicatorHeader: View {
    @Binding var indicator: Indicator
    /// May the Mac's indicators be changed?
    let canChange: Bool
    /// Is it a new indicator, whose name field takes the focus?
    let isNew: Bool
    /// A line under the description, or `nil` for none.
    var note: String?
    /// Is the symbol and color popover showing?
    @State private var choosesLook = false
    @FocusState private var namesIt: Bool

    var body: some View {
        HStack(alignment: .top, spacing: 14) {
            Button { choosesLook = true } label: { tile }
                .buttonStyle(.plain)
                .help("Symbol and color")
                .accessibilityLabel("Symbol and color")
                .popover(isPresented: $choosesLook, arrowEdge: .bottom) {
                    SymbolPicker(indicator: $indicator) { choosesLook = false }
                }
            VStack(alignment: .leading, spacing: 6) {
                TextField("Name", text: $indicator.name, prompt: Text("Name"))
                    .labelsHidden()
                    .textFieldStyle(.roundedBorder)
                    .font(.title3.weight(.semibold))
                    .focused($namesIt)
                TextField("Description", text: $indicator.description, prompt: Text("Add a description"),
                          axis: .vertical)
                    .labelsHidden()
                    .lineLimit(1...4)
                    .textFieldStyle(.plain)
                    .foregroundStyle(.secondary)
                if let note {
                    Label(note, systemImage: "info.circle").font(.caption).foregroundStyle(.secondary)
                }
            }
        }
        .disabled(!canChange)
        .onAppear {
            /// A new window's first responder is set once it's on screen, so the focus waits a turn.
            guard isNew else { return }
            DispatchQueue.main.async { namesIt = true }
        }
    }

    /// The symbol on a rounded tile tinted with its color, with a pencil that says it can be changed.
    private var tile: some View {
        RoundedRectangle(cornerRadius: 12)
            .fill(indicator.tint.opacity(0.18))
            .frame(width: 56, height: 56)
            .overlay { IndicatorSymbol(indicator: indicator).font(.system(size: 26)) }
            .overlay(alignment: .bottomTrailing) {
                Image(systemName: "pencil.circle.fill")
                    .font(.system(size: 15))
                    .foregroundStyle(.secondary)
                    .background(Circle().fill(.background))
                    .offset(x: 4, y: 4)
            }
            .contentShape(RoundedRectangle(cornerRadius: 12))
    }
}
