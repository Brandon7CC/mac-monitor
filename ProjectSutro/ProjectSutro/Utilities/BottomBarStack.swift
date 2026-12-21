//
//  BottomBarStack.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/10/26.
//

import SwiftUI


// MARK: - Bottom bar
/// A scrolling view with a bar of controls pinned below it. On macOS 26 and later the bar sits over the view's bottom
/// edge with no divider or background of its own, so the content scrolls under it with the system's scroll edge
/// effect. Before 26 the bar sits below a divider, as it always has.
struct BottomBarStack<Content: View, Bar: View>: View {
    /// The view the bar is pinned to, such as a form.
    @ViewBuilder let content: Content
    /// The bar's controls, in a row.
    @ViewBuilder let bar: Bar

    var body: some View {
        if #available(macOS 26, *) {
            content.safeAreaBar(edge: .bottom) { padded }
        } else {
            VStack(spacing: 0) {
                content
                Divider()
                padded
            }
        }
    }

    /// The bar, inset from the window's edges.
    private var padded: some View {
        bar.padding(.horizontal, 20).padding(.vertical, 12)
    }
}
