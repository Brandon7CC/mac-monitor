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
            self?.set(event.modifierFlags.contains(.command))
            return event
        }
        NotificationCenter.default.addObserver(forName: NSApplication.didResignActiveNotification, object: nil,
                                               queue: .main) { [weak self] _ in self?.set(false) }
    }

    /// Read the key as it is now: it may have been pressed or let go while another app was in front.
    func look() {
        set(NSEvent.modifierFlags.contains(.command))
    }

    /// Take the key's state, and say so only when it changed: every link on screen is drawn again when it does.
    ///
    /// - Parameter held: Is Command held?
    private func set(_ held: Bool) {
        if isHeld != held { isHeld = held }
    }
}


// MARK: - Finder link
/// Makes a fact's value a link to its file: Command-click shows the file or folder in the Finder. While Command is
/// held with the pointer over the value, it has a dotted underline in the link color and the pointer is a hand, as a
/// link in Xcode is. Without Command the value is text to select, as before.
///
/// The value is looked up once, off the main thread, so drawing a fact never waits on a disk. A value that names
/// nothing on this Mac stays plain text.
struct FinderLink: ViewModifier {
    /// The value: a full path.
    let path: String

    @ObservedObject private var command = CommandKey.shared
    /// Is the pointer over the value?
    @State private var isOver = false
    /// The file or folder the value names on this Mac, once it's looked up.
    @State private var file: URL?

    /// - Parameter value: A fact's value.
    /// - Returns: Whether it could be a file's full path. Only ``file(at:)`` says whether it is one.
    static func mayName(_ value: String?) -> Bool {
        value?.hasPrefix("/") == true
    }

    /// - Parameter path: A full path.
    /// - Returns: The file or folder it names on this Mac, or `nil` when there's none. A trace's path names whatever
    ///   is at that path here. A symbolic link is the link itself, whether or not what it points at exists.
    static func file(at path: String) -> URL? {
        (try? FileManager.default.attributesOfItem(atPath: path)) == nil ? nil : URL(fileURLWithPath: path)
    }

    /// Is it a link right now?
    private var isLink: Bool {
        isOver && command.isHeld && file != nil
    }

    func body(content: Content) -> some View {
        content
            .underline(isLink, pattern: .dot, color: Color(nsColor: .linkColor))
            .overlay {
                // Above the text, which would take the click to select.
                if isLink, let file {
                    LinkArea { NSWorkspace.shared.activateFileViewerSelecting([file]) }
                }
            }
            .onHover { over in
                if over { command.look() }
                isOver = over
            }
            .help(file == nil ? "" : "Command-click to show in the Finder")
            .task(id: path) {
                file = await Task.detached(priority: .utility) { [path] in Self.file(at: path) }.value
            }
    }
}


// MARK: - Link area
/// The part of a link that takes the click, with a hand for a pointer. The hand is a cursor rectangle, so AppKit puts
/// the pointer back when the area goes or the pointer leaves it.
private struct LinkArea: NSViewRepresentable {
    /// Called when the area is clicked.
    let clicked: () -> Void

    func makeNSView(context: Context) -> Area {
        Area()
    }

    func updateNSView(_ view: Area, context: Context) {
        view.clicked = clicked
    }

    /// The view under the pointer.
    final class Area: NSView {
        var clicked: () -> Void = {}

        override func resetCursorRects() {
            addCursorRect(bounds, cursor: .pointingHand)
        }

        /// Taken, so the text below doesn't start a selection.
        override func mouseDown(with event: NSEvent) {}

        override func mouseUp(with event: NSEvent) {
            if bounds.contains(convert(event.locationInWindow, from: nil)) { clicked() }
        }
    }
}
