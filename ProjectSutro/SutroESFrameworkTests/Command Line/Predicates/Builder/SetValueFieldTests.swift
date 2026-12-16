//
//  SetValueFieldTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/15/26.
//

import XCTest
import AppKit
@testable import SutroESFramework


// MARK: - Set value field
/// Pins the badge a set's field shows when its tokens don't fit: how many it stands for, none when they fit, and none
/// while the field is edited, when its tokens scroll.
@MainActor
final class SetValueFieldTests: XCTestCase {
    private static let members = ["public.zip-archive", "com.apple.xar-archive", "com.apple.disk-image-udif",
                                  "org.gnu.gnu-zip-archive", "public.tar-archive"]

    /// - Parameter width: The field's width.
    /// - Returns: A field that wide, holding the members.
    private func field(width: CGFloat) -> SetValueField {
        let field = SetValueField(frame: NSRect(x: 0, y: 0, width: width, height: 24))
        field.cell?.wraps = false
        field.objectValue = Self.members
        return field
    }

    /// A narrow field counts the tokens that don't fit whole, and a wide one counts none.
    func testTheBadgeCountsTheTokensThatDontFit() throws {
        let narrow = field(width: 300)
        let widths = narrow.tokenWidths
        XCTAssertEqual(widths.count, Self.members.count)
        XCTAssertTrue(widths.allSatisfy { $0 > 0 })
        XCTAssertGreaterThan(narrow.hiddenCount, 0)
        XCTAssertLessThan(narrow.hiddenCount, Self.members.count)
        XCTAssertEqual(field(width: widths.reduce(0, +) + 40).hiddenCount, 0)
        narrow.setFrameSize(NSSize(width: 4_000, height: 24))
        XCTAssertEqual(narrow.hiddenCount, 0)
        narrow.objectValue = Self.members + Self.members
        narrow.setFrameSize(NSSize(width: 300, height: 24))
        XCTAssertGreaterThan(narrow.hiddenCount, Self.members.count)
    }

    /// Once the field is drawn, the badge is above the view AppKit adds to draw its tokens, so it hides the token
    /// it cuts.
    func testTheBadgeIsAboveTheTokens() throws {
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 400, height: 100), styleMask: [.titled],
                              backing: .buffered, defer: false)
        let field = field(width: 300)
        window.contentView?.addSubview(field)
        window.displayIfNeeded()
        field.objectValue = Self.members.reversed()
        window.displayIfNeeded()
        XCTAssertGreaterThan(field.hiddenCount, 0)
        XCTAssertTrue(field.badgeIsOnTop)
    }

    /// Editing the field hides the badge, and ending the edit shows it again.
    func testEditingHidesTheBadge() throws {
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 400, height: 100), styleMask: [.titled],
                              backing: .buffered, defer: false)
        let field = field(width: 300)
        window.contentView?.addSubview(field)
        let hidden = field.hiddenCount
        XCTAssertGreaterThan(hidden, 0)
        XCTAssertTrue(window.makeFirstResponder(field))
        XCTAssertEqual(field.hiddenCount, 0)
        XCTAssertTrue(window.makeFirstResponder(nil))
        XCTAssertEqual(field.hiddenCount, hidden)
    }
}
