//
//  DestructiveLabel.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/10/26.
//

import SwiftUI


// MARK: - Destructive label
/// Draws a destructive push button's label in red, as macOS draws a destructive action. A push button keeps its gray
/// label for `role: .destructive`, so a button that deletes or removes something says so by color too. Disabled, the
/// label is a paler red.
struct DestructiveLabel: ViewModifier {
    @Environment(\.isEnabled) private var isEnabled

    func body(content: Content) -> some View {
        content.foregroundStyle(isEnabled ? Color.red : Color.red.opacity(0.4))
    }
}

extension View {
    /// - Returns: The button with its label in red, paler while it's disabled.
    func destructiveLabel() -> some View {
        modifier(DestructiveLabel())
    }
}
