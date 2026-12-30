//
//  ProcessLineageRow.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/15/26.
//

import SwiftUI
import SutroESFramework


// MARK: - A process in the lineage sidebar
/// One process in Event Facts' lineage sidebar. A node on a rail joins it to the rows above and below. Beside the node
/// are its name and signer, and under them its pid and user. A process the indicators marked has their dot, colored as
/// in the event tables.
struct ProcessLineageRow: View {
    /// How a row looks.
    enum Style {
        /// A process whose event the trace has. It can be chosen.
        case event
        /// The event Event Facts shows.
        case focal
        /// launchd, which started before recording.
        case launchd
        /// A launched-by parent whose exec isn't in the trace.
        case missing
    }

    /// The process's name.
    let name: String
    /// The line under the name, such as `pid 31514 · quintus`.
    let detail: String
    /// A shorter line for a narrow sidebar, when there is one.
    var shortDetail: String?
    /// The node's symbol: how the process relates to the row below.
    let systemImage: String
    let style: Style
    /// How the process is signed, when its event says.
    var signer: CodeSigningType?
    /// The indicators that marked its event.
    var marks: EventMarks?
    /// Does the rail go on to the row above?
    var joinsAbove = true
    /// Does the rail go on to the row below?
    var joinsBelow = true

    /// The node's diameter.
    private static let node: CGFloat = 20
    /// Space above and below the row's text.
    private static let inset: CGFloat = 5
    /// The row's inset from the sidebar's edges.
    private static let sideInset: CGFloat = 10

    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            nodeView
            VStack(alignment: .leading, spacing: 1) {
                /// A narrow sidebar drops the signer before it cuts the name.
                ViewThatFits(in: .horizontal) {
                    nameLine(showsSigner: true)
                    nameLine(showsSigner: false)
                }
                ViewThatFits(in: .horizontal) {
                    detailText(detail)
                    detailText(shortDetail ?? detail)
                }
            }
            .padding(.top, 1)
        }
        .padding(.vertical, Self.inset)
        .background(alignment: .topLeading) {
            Rail(joinsAbove: joinsAbove, joinsBelow: joinsBelow, x: Self.node / 2, nodeTop: Self.inset,
                 nodeBottom: Self.inset + Self.node)
                .stroke(HierarchicalShapeStyle.quaternary, lineWidth: 1.5)
        }
        .background {
            if style == .focal {
                RoundedRectangle(cornerRadius: 6)
                    .fill(Color.accentColor.opacity(0.16))
                    .padding(.horizontal, -6)
            }
        }
        .accessibilityElement(children: .combine)
        /// No inset above or below, so the row fills its cell and the rails of neighboring rows meet.
        .listRowInsets(EdgeInsets(top: 0, leading: Self.sideInset, bottom: 0, trailing: Self.sideInset))
    }

    /// The name, the signer when it's shown, and the indicators' dot at the trailing edge.
    ///
    /// - Parameter showsSigner: Show the signer's badge?
    /// - Returns: The line.
    private func nameLine(showsSigner: Bool) -> some View {
        HStack(spacing: 5) {
            Text(name)
                .font(.body.monospaced().weight(.semibold))
                .foregroundStyle(style == .missing ? HierarchicalShapeStyle.tertiary : .primary)
                .lineLimit(1)
                .truncationMode(.middle)
            if showsSigner, let badge = signer?.badge {
                SignerBadge(title: badge.title, tint: badge.tint)
            }
            Spacer(minLength: 0)
            if let marks, let severity = marks.dot {
                Circle()
                    .fill(severity.tint)
                    .frame(width: 7, height: 7)
                    .help(marks.dotHelp)
            }
        }
    }

    /// - Parameter text: The line under the name.
    /// - Returns: It in the caption font, secondary.
    private func detailText(_ text: String) -> some View {
        Text(text)
            .font(.caption)
            .foregroundStyle(.secondary)
            .lineLimit(1)
            .truncationMode(.middle)
    }

    /// The node: the symbol in a circle, filled with the accent color on the event Event Facts shows, and outlined for
    /// a process the trace doesn't have.
    private var nodeView: some View {
        Image(systemName: systemImage)
            .font(.system(size: 10, weight: .semibold))
            .foregroundStyle(symbolStyle)
            .frame(width: Self.node, height: Self.node)
            .background(Circle().fill(style == .focal ? Color.accentColor : Color.secondary.opacity(0.16)))
            .overlay(style == .missing ? Circle().strokeBorder(HierarchicalShapeStyle.tertiary, lineWidth: 1) : nil)
    }

    /// The node symbol's color: white on the accent color, the accent color on a process the trace has, else dimmed.
    private var symbolStyle: AnyShapeStyle {
        switch style {
        case .focal: return AnyShapeStyle(Color.white)
        case .event: return AnyShapeStyle(TintShapeStyle.tint)
        case .launchd: return AnyShapeStyle(HierarchicalShapeStyle.secondary)
        case .missing: return AnyShapeStyle(HierarchicalShapeStyle.tertiary)
        }
    }
}


// MARK: - Rail
/// The rail through a row's node: from the row's top to the node, and from the node to the row's bottom. Each end runs
/// a little past the row, so the rows' rails meet.
private struct Rail: Shape {
    let joinsAbove: Bool
    let joinsBelow: Bool
    /// The rail's x, the node's center.
    let x: CGFloat
    let nodeTop: CGFloat
    let nodeBottom: CGFloat

    /// How far each end runs past the row.
    private static let overlap: CGFloat = 3
    /// The gap between the rail and the node.
    private static let gap: CGFloat = 2

    /// - Parameter rect: The row's bounds.
    /// - Returns: The rail's segments.
    func path(in rect: CGRect) -> Path {
        var path = Path()
        if joinsAbove {
            path.move(to: CGPoint(x: x, y: rect.minY - Self.overlap))
            path.addLine(to: CGPoint(x: x, y: nodeTop - Self.gap))
        }
        if joinsBelow {
            path.move(to: CGPoint(x: x, y: nodeBottom + Self.gap))
            path.addLine(to: CGPoint(x: x, y: rect.maxY + Self.overlap))
        }
        return path
    }
}


// MARK: - Signer badge
/// How a process is signed, in a small tinted capsule beside its name.
private struct SignerBadge: View {
    let title: String
    let tint: Color

    var body: some View {
        Text(title)
            .font(.caption2.weight(.semibold))
            .foregroundStyle(tint)
            .lineLimit(1)
            .fixedSize()
            .padding(.horizontal, 4)
            .padding(.vertical, 1)
            .background(tint.opacity(0.18), in: RoundedRectangle(cornerRadius: 4))
    }
}


extension CodeSigningType {
    /// Its badge in the lineage sidebar: blue for Developer ID and App Store, orange for adhoc and unsigned. Apple's
    /// own processes have none, as most of a tree is theirs, and neither does unknown.
    var badge: (title: String, tint: Color)? {
        switch self {
        case .developerId: return ("Developer ID", .blue)
        case .appStore: return ("App Store", .blue)
        case .adhoc: return ("Adhoc", .orange)
        case .unsigned: return ("Unsigned", .orange)
        case .platform, .unknown: return nil
        }
    }
}
