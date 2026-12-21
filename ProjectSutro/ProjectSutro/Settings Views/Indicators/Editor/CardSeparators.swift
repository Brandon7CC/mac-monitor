//
//  CardSeparators.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/16/26.
//

import SwiftUI


// MARK: - Card separators
/// The ends of the lines between a grouped form's rows, where a card is wider than the form draws them. On macOS 27
/// a grouped form draws its lines at most 684 points wide, centered, so a wider card's lines stop short. This draws
/// what's missing on each side, so a line spans its row. A card's first row has no line above it, and says so with
/// ``SwiftUI/View/firstInCard()``. Where the form's lines span the row, as on macOS 13, it draws nothing.
struct CardSeparators: ViewModifier {
    /// How far above a row's content the form draws the line above it.
    static let lineOffset: CGFloat = 11
    /// How wide a grouped form draws the line between two rows at most, once ``measure()`` has read it at launch.
    /// Until then it draws nothing.
    @MainActor private(set) static var measured: CGFloat?

    /// - Parameter content: A row of the form.
    /// - Returns: The row, with the ends of the line along its top, unless it's a card's first.
    func body(content: Content) -> some View {
        content
            .overlayPreferenceValue(FirstInCard.self) { isFirst in
                GeometryReader { geometry in
                    let side = (geometry.size.width - (Self.measured ?? .greatestFiniteMagnitude)) / 2
                    if !isFirst, side >= 1 {
                        HStack(spacing: 0) {
                            line(side)
                            Spacer(minLength: 0)
                            line(side)
                        }
                        .frame(width: geometry.size.width)
                        .offset(y: -Self.lineOffset)
                    }
                }
            }
    }

    /// - Parameter width: How long the line is.
    /// - Returns: A part of a line between two rows.
    private func line(_ width: CGFloat) -> some View {
        VStack(spacing: 0) { Divider() }.frame(width: width)
    }

    /// Lay out a grouped form far wider than any screen, off screen, and keep how wide its row is in ``measured``.
    /// It lays out a view of its own, so it runs once at launch, outside any view's update.
    @MainActor static func measure() {
        guard measured == nil else { return }
        final class Width { var value = CGFloat.greatestFiniteMagnitude }
        let width = Width()
        let form = Form {
            Section {
                // Read as the form lays out, since onAppear comes after this returns.
                GeometryReader { geometry -> Color in
                    width.value = geometry.size.width
                    return Color.clear
                }
                .frame(height: 1)
            }
        }
        .formStyle(.grouped)
        let host = NSHostingView(rootView: form)
        host.frame = NSRect(x: 0, y: 0, width: 8_000, height: 200)
        host.layoutSubtreeIfNeeded()
        guard width.value < .greatestFiniteMagnitude else { return }
        measured = width.value
    }
}

/// Does this row go without a line above it? A card's first row sets it, and so does a section's title or footer.
struct FirstInCard: PreferenceKey {
    static let defaultValue = false

    /// - Parameters:
    ///   - value: What the views so far say.
    ///   - nextValue: What the next view says.
    static func reduce(value: inout Bool, nextValue: () -> Bool) {
        value = value || nextValue()
    }
}

extension View {
    /// - Returns: The view, marked as its card's first row, or a section's title or footer, so ``CardSeparators`` draws
    ///   no line above it.
    func firstInCard() -> some View {
        preference(key: FirstInCard.self, value: true)
    }
}
