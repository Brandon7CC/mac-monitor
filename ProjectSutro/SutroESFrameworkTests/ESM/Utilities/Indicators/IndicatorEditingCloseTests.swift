//
//  IndicatorEditingCloseTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/15/26.
//

import XCTest
@testable import SutroESFramework


// MARK: - Closing an editor
/// Pins how an editor's window answers its close button, File > Close, Cancel and Escape: it closes with nothing
/// unsaved, asks with changes unsaved, and stays while a save waits for the Security Extension's answer.
final class IndicatorEditingCloseTests: XCTestCase {
    /// An editor whose save is on its way doesn't close or offer Don't Save, so the Mac never takes edits the user
    /// chose to lose, and a refusal has the editor to show it.
    func testAnEditorWaitingForItsSaveDoesntClose() {
        XCTAssertEqual(IndicatorEditing.closeAnswer(isEdited: true, isSaving: true), .wait)
        XCTAssertEqual(IndicatorEditing.closeAnswer(isEdited: false, isSaving: true), .wait)
        XCTAssertEqual(IndicatorEditing.closeAnswer(isEdited: true, isSaving: false), .ask)
        XCTAssertEqual(IndicatorEditing.closeAnswer(isEdited: false, isSaving: false), .close)
    }
}
