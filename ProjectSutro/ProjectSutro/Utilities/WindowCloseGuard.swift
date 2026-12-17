//
//  WindowCloseGuard.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/10/26.
//

import SwiftUI


// MARK: - Close guard
/// Asks a SwiftUI window's view before the window closes from its close button or File > Close. SwiftUI has no way to
/// refuse that on macOS 13, so the window's delegate is wrapped: the wrapper answers `windowShouldClose(_:)` and hands
/// every other call to SwiftUI's own delegate. `NSWindow.close()` doesn't ask, so a view closes its window with it
/// once it's decided, and `NSWindow.performClose(_:)` asks, for a Cancel button. It also draws the dot in the close
/// button while the view has changes unsaved.
struct WindowCloseGuard: NSViewRepresentable {
    /// Does the view have changes unsaved? The window's close button shows a dot while it does.
    var isEdited = false
    /// Told the window once the view is in it, after the view's update.
    var found: (NSWindow) -> Void = { _ in }
    /// Asked as the window is about to close. `false` keeps it open.
    let shouldClose: (NSWindow) -> Bool

    func makeNSView(context: Context) -> GuardView {
        GuardView()
    }

    func updateNSView(_ view: GuardView, context: Context) {
        view.found = found
        view.shouldClose = shouldClose
        view.isEdited = isEdited
        view.install()
    }

    /// The view that finds the window, and keeps the wrapper while the window has it.
    final class GuardView: NSView {
        var found: (NSWindow) -> Void = { _ in }
        var shouldClose: (NSWindow) -> Bool = { _ in true }
        var isEdited = false
        private var wrapper: DelegateWrapper?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            install()
        }

        /// Show whether the view has changes unsaved, and wrap the window's delegate, again if SwiftUI set its own
        /// since. The first time, tell the view its window.
        func install() {
            guard let window else { return }
            window.isDocumentEdited = isEdited
            guard window.delegate !== wrapper else { return }
            if wrapper == nil {
                let found = found
                DispatchQueue.main.async { found(window) }
            }
            let wrapper = DelegateWrapper(wrapping: window.delegate) { [weak self] in self?.shouldClose($0) ?? true }
            self.wrapper = wrapper
            window.delegate = wrapper
        }
    }

    /// A window delegate that answers whether to close, and passes every other call to the delegate it wraps.
    final class DelegateWrapper: NSObject, NSWindowDelegate {
        private weak var wrapped: NSWindowDelegate?
        private let shouldClose: (NSWindow) -> Bool

        /// - Parameters:
        ///   - wrapped: The window's delegate before, SwiftUI's.
        ///   - shouldClose: Asked as the window is about to close.
        init(wrapping wrapped: NSWindowDelegate?, shouldClose: @escaping (NSWindow) -> Bool) {
            self.wrapped = wrapped
            self.shouldClose = shouldClose
        }

        func windowShouldClose(_ sender: NSWindow) -> Bool {
            shouldClose(sender) && wrapped?.windowShouldClose?(sender) ?? true
        }

        override func responds(to selector: Selector!) -> Bool {
            super.responds(to: selector) || wrapped?.responds(to: selector) == true
        }

        override func forwardingTarget(for selector: Selector!) -> Any? {
            wrapped?.responds(to: selector) == true ? wrapped : super.forwardingTarget(for: selector)
        }
    }
}
