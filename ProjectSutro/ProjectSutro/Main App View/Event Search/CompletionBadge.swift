//
//  CompletionBadge.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/9/26.
//

import SwiftUI
import SutroESFramework


// MARK: - Badges
/// What a completion or a library row is, as Xcode badges its completions: K a key, R related events, W a keyword,
/// V a value, C a collection, S a saved predicate, and a clock a recent one.
struct CompletionBadge: View {
    enum Kind {
        case key, related, keyword, value, collection, saved, recent
    }

    let kind: Kind

    /// Each kind's letter and color, as its text is colored in the editor (``PredicateSyntax``). A recent row has a
    /// clock instead of a letter.
    private static let looks: [Kind: (letter: String, color: Color)] = [
        .key: ("K", Color(nsColor: PredicateSyntax.keyColor)),
        .related: ("R", Color(nsColor: PredicateSyntax.variableColor)),
        .keyword: ("W", Color(nsColor: PredicateSyntax.keywordColor)),
        .value: ("V", Color(nsColor: PredicateSyntax.stringColor)),
        .collection: ("C", Color(nsColor: PredicateSyntax.collectionColor)),
        .saved: ("S", .orange),
        .recent: ("", .gray),
    ]

    /// - Parameter kind: A completion's kind.
    init(kind: PredicateText.Completion.Item.Kind) {
        switch kind {
        case .key: self.kind = .key
        case .related: self.kind = .related
        case .keyword: self.kind = .keyword
        case .value: self.kind = .value
        case .collection: self.kind = .collection
        }
    }

    /// - Parameter kind: A library row's kind.
    init(_ kind: Kind) {
        self.kind = kind
    }

    var body: some View {
        Group {
            if kind == .recent {
                Image(systemName: "clock").font(.system(size: 9, weight: .bold))
            } else {
                Text(Self.looks[kind]?.letter ?? "").font(.system(size: 10, weight: .bold))
            }
        }
        .foregroundStyle(.white)
        .frame(width: 16, height: 16)
        .background(Self.looks[kind]?.color ?? .gray, in: RoundedRectangle(cornerRadius: 4))
        .accessibilityHidden(true)
    }
}
