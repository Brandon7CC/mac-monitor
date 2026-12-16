//
//  PickerLineViewTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/16/26.
//

import XCTest
import AppKit
@testable import SutroESFramework


/// A value's line in the value picker.
@MainActor
final class PickerLineViewTests: XCTestCase {
    /// Every line's bar starts at the same point, whatever its count's digits.
    func testBarsStartAtOnePoint() throws {
        let picker = ValuePicker(model: ValuePickerModel(keyPath: "event.exec.target.codesigning_flag_names",
                                                         members: []),
                                 collections: [], seen: nil)
        let most = 18_431
        let starts = try [most, 1_204, 23, 5].map { count in
            let line = PickerLineView(frame: NSRect(x: 0, y: 0, width: 420, height: 24))
            line.show("CS_VALID", isMonospaced: true, state: .off, detail: "Dynamically valid", count: count,
                      most: most, picker: picker)
            line.layoutSubtreeIfNeeded()
            let bar = try XCTUnwrap(line.descendants.first { $0 is SeenBar })
            return bar.convert(bar.bounds, to: line).minX
        }
        XCTAssertEqual(Set(starts).count, 1, "Bars start at \(starts)")
    }
}


private extension NSView {
    /// The view's subviews, and theirs.
    var descendants: [NSView] {
        subviews + subviews.flatMap(\.descendants)
    }
}
