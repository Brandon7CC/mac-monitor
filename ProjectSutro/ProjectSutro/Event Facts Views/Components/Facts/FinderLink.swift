//
//  FinderLink.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/30/26.
//

import SwiftUI


// MARK: - Command key
/// Whether Command is held, for a value that acts as a link while it is. It hears the key only while Mac Monitor is
/// in front, so it takes the key as let go when another app comes in front, and a view asks it to look again when
/// the pointer comes over it.
final class CommandKey: ObservableObject {
    static let shared = CommandKey()

    /// Is Command held?
    @Published private(set) var isHeld = false

    private init() {
        NSEvent.addLocalMonitorForEvents(matching: .flagsChanged) { [weak self] event in
            self?.isHeld = event.modifierFlags.contains(.command)
            return event
        }
        NotificationCenter.default.addObserver(forName: NSApplication.didResignActiveNotification, object: nil,
                                               queue: .main) { [weak self] _ in self?.isHeld = false }
    }

    /// Read the key as it is now: it may have been pressed or let go while another app was in front.
    func look() {
        isHeld = NSEvent.modifierFlags.contains(.command)
    }
}


// MARK: - Finder link
/// Makes a fact's value a link to its file: Command-click shows the file or folder in the Finder. While Command is
/// held with the pointer over the value, it has a dotted underline in the link color and the pointer is a hand, as a
/// link in Xcode is. Without Command the value is text to select, as before.
struct FinderLink: ViewModifier {
    /// The file or folder the value names.
    let file: URL

    @ObservedObject private var command = CommandKey.shared
    /// Is the pointer over the value?
    @State private var isOver = false

    /// - Parameter value: A fact's value.
    /// - Returns: The file or folder it names, if it's a full path to one on this Mac. A trace's path names whatever
    ///   is at that path here.
    static func file(at value: String?) -> URL? {
        guard let value, value.hasPrefix("/"), FileManager.default.fileExists(atPath: value) else { return nil }
        return URL(fileURLWithPath: value)
    }

    /// Is it a link right now?
    private var isLink: Bool {
        isOver && command.isHeld
    }

    func body(content: Content) -> some View {
        content
            .underline(isLink, pattern: .dot, color: Color(nsColor: .linkColor))
            .overlay {
                /// Above the text, which would take the click to select.
                if isLink {
                    Color.clear.contentShape(Rectangle())
                        .onTapGesture { NSWorkspace.shared.activateFileViewerSelecting([file]) }
                        .onContinuousHover { _ in NSCursor.pointingHand.set() }
                }
            }
            .onHover { over in
                if over { command.look() }
                isOver = over
            }
            .help("Command-click to show in the Finder")
    }
}
