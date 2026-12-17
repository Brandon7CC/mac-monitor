//
//  PredicateBuilderKeyComparisonTests.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 12/16/26.
//

import XCTest
import AppKit
@testable import SutroESFramework


// MARK: - Keys compared with keys
/// Pins another key of the same kind as a row's value: what the builder takes, the Security Extension compiles, and
/// what the compiler refuses the builder refuses in words. It covers the operator menu's Another Key item, the other
/// key's list, how a change of event moves the keys, and each shipped indicator that compares keys or counts.
@MainActor
final class PredicateBuilderKeyComparisonTests: XCTestCase {
    /// - Parameter text: A rule's rows, which the Security Extension runs on an event.
    /// - Returns: Why it can't run them, or `nil`.
    private func problem(_ text: String) -> String? {
        IndicatorCompiler.problem(with: "event.exec != nil AND (\(text))").map { "\($0)" }
    }

    // MARK: Another key
    /// A key compared with another key of its kind shows in the builder and reads back as it was.
    func testKeyComparisonsRoundTrip() throws {
        for text in ["event.close.yara_scan.rules.@count == event.close.yara_scan.report_only.@count",
                     "event.exec.args.@count > event.exec.env.@count",
                     "process.executable.path == process.signing_id",
                     "process.executable.path BEGINSWITH process.signing_id",
                     "process.executable.path ENDSWITH[c] process.signing_id",
                     "process.executable.path ==[cd] process.signing_id",
                     "NOT process.executable.path == process.signing_id",
                     "process.ppid != process.pid",
                     "process.ppid <= process.pid",
                     "event.exec.target.is_adhoc_signed == process.is_platform_binary",
                     "event.exec != nil AND process.ppid < process.pid AND process.signing_id == 'a'"] {
            let shown = try builderRoundTrip(text)
            XCTAssertEqual(shown.shown, shown.parsed, text)
            XCTAssertNil(problem(text), text)
        }
        let view = try XCTUnwrap(PredicateBuilder.rowViews(in: builderRoundTrip("process.ppid < process.pid").editor)
            .first)
        XCTAssertEqual(view.row.value, .key("process.pid"))
        XCTAssertTrue(view.row.comparesWithKey)
        XCTAssertEqual(PredicateBuilder.text(of: view.row.predicate), "process.ppid < process.pid")
    }

    /// What the compiler refuses of two keys, the builder refuses in its own words.
    func testRefusedKeyComparisons() throws {
        let refused: [(text: String, reason: String)] = [
            (#"ANY event.exec.args == process.signing_id"#, "The builder can't show ANY with a key."),
            (#"ALL event.exec.args == process.signing_id"#, "The builder can't show ALL."),
            ("process.ppid == process.signing_id",
             "The builder can't show process.ppid compared with process.signing_id, which holds text."),
            ("process.signing_id == process.ppid",
             "The builder can't show process.signing_id compared with process.ppid, which holds a number."),
            ("process.ppid == nothing.known", "The builder can't show a comparison with a key it doesn't know."),
            ("process.executable.path CONTAINS process.signing_id",
             "The builder can't show CONTAINS with a key."),
            ("process.executable.path IN process.signing_id", "The builder can't show IN with a key."),
            ("process.executable.path LIKE process.signing_id", "The builder can't show LIKE with a key."),
            ("process.ppid == process.pid.@count", "The builder can't show @count."),
            ("process.ppid == event.exec.args.@sum", "The builder can't show @sum."),
            ("event.exec.args.@count > event.exec.args.@sum", "The builder can't show @sum."),
        ]
        for (text, reason) in refused {
            guard case .failure(let refusal) = PredicateBuilder.read(text) else {
                XCTFail("The builder took \(text)")
                continue
            }
            XCTAssertEqual(refusal.description, reason, text)
        }
    }

    /// A key offered for a key is the same kind, and never one `ANY` compares. Through the builder's operators, each
    /// pair offered compiles, which keeps the builder from offering what the Security Extension refuses.
    func testEveryPairOfferedCompiles() throws {
        var pairs = 0
        for kind in PredicateBuilderRow.Kind.allCases {
            let keys = KeyPathChoices.all.filter {
                PredicateBuilderRow.kind(of: $0) == kind && !PredicateBuilderRow.comparesWithAny($0)
            }
            XCTAssertGreaterThan(keys.count, 3, "\(kind)")
            let operators = PredicateBuilderRow.operators.filter { $0.kinds.contains(kind) && $0.takesKey }
            XCTAssertFalse(operators.isEmpty, "\(kind)")
            let stride = max(1, keys.count / 40)
            for (index, key) in keys.enumerated() where index % stride == 0 {
                let other = keys[(index * 7 + 3) % keys.count]
                for op in operators {
                    var row = PredicateBuilderRow.blank
                    row.setKey(key, event: nil)
                    row.setOperator(op, collections: [])
                    row.useAnotherKey(true)
                    row.setComparedKey(other)
                    XCTAssertTrue(row.comparesWithKey, "\(key) \(op.title)")
                    let text = PredicateBuilder.text(of: row.predicate)
                    XCTAssertNil(problem(text), text)
                    XCTAssertNil(PredicateBuilder.refusal(of: try indicatorPredicate(text)), text)
                    pairs += 1
                }
            }
        }
        XCTAssertGreaterThan(pairs, 200)
    }

    /// A row offers another key where the compiler takes one: the operators of the compiler's, with a key of one kind
    /// and no `ANY`, and `[c]` and `[d]` on text alone.
    func testWhereAnotherKeyIsOffered() throws {
        var row = PredicateBuilderRow.blank
        row.setKey("process.signing_id", event: nil)
        XCTAssertTrue(row.offersAnotherKey)
        let takes = PredicateBuilderRow.operators.filter { $0.takesKey }
        XCTAssertEqual(Set(takes.map(\.type)), [.equalTo, .notEqualTo, .lessThan, .lessThanOrEqualTo, .greaterThan,
                                                .greaterThanOrEqualTo, .beginsWith, .endsWith])
        XCTAssertTrue(takes.allSatisfy { !$0.negated && $0.shape == .scalar })
        for op in PredicateBuilderRow.operators where !op.takesKey {
            var other = row
            other.setOperator(op, collections: ["x"])
            XCTAssertFalse(other.offersAnotherKey, op.title)
            other.useAnotherKey(true)
            XCTAssertFalse(other.comparesWithKey, op.title)
        }
        var list = PredicateBuilderRow.blank
        list.setKey("event.exec.args", event: nil)
        XCTAssertTrue(list.isAny)
        XCTAssertFalse(list.offersAnotherKey)
        list.useAnotherKey(true)
        XCTAssertFalse(list.comparesWithKey)
    }

    /// Turning on another key empties the value, and off puts back an empty constant. The row keeps the key when the
    /// operator changes to another that takes one, and loses it for one that doesn't.
    func testSwitchingTheValue() {
        var row = PredicateBuilderRow.blank
        row.setKey("process.signing_id", event: nil)
        row.setTyped(.text("a"))
        row.useAnotherKey(true)
        XCTAssertEqual(row.value, .key(""))
        row.setComparedKey("event.exec.target.signing_id")
        XCTAssertEqual(PredicateBuilder.text(of: row.predicate),
                       "process.signing_id == event.exec.target.signing_id")
        row.setOperator(PredicateBuilderRow.operators.first { $0.type == .beginsWith && !$0.negated }!,
                        collections: [])
        XCTAssertEqual(row.value, .key("event.exec.target.signing_id"))
        row.setOperator(PredicateBuilderRow.operators.first { $0.type == .contains && !$0.negated }!, collections: [])
        XCTAssertEqual(row.value, .text(""))
        row.useAnotherKey(true)
        XCTAssertFalse(row.comparesWithKey)
        row.setOperator(PredicateBuilderRow.operators[0], collections: [])
        row.useAnotherKey(true)
        row.setComparedKey("process.executable.path")
        row.setKey("process.ppid", event: nil)
        XCTAssertEqual(row.value, .text(""))
        XCTAssertEqual(row.kind, .number)
        row.useAnotherKey(true)
        row.setComparedKey("process.pid")
        row.useAnotherKey(false)
        XCTAssertEqual(row.value, .text(""))
    }

    /// A row that hasn't had its other key picked yet writes nothing, as a row without a key doesn't.
    func testABlankOtherKey() throws {
        var row = PredicateBuilderRow.blank
        row.setKey("process.signing_id", event: nil)
        row.useAnotherKey(true)
        let comparison = try XCTUnwrap(row.predicate as? NSComparisonPredicate)
        XCTAssertTrue(PredicateBuilderRow.isBlank(comparison))
        XCTAssertNil(PredicateBuilder.filled(row.predicate))
    }

    // MARK: Changing the event
    /// A count, and a key that another key is compared with, change with the event as any key does: moved to the new
    /// event's when it has the same one, and cleared when it hasn't.
    func testCountsAndKeysFollowAnEventChange() throws {
        let add = "event.btm_launch_item_add.item.", remove = "event.btm_launch_item_remove.item."
        let count = "where_froms.@count"
        let moved = PredicateEvent.rewriting(try indicatorPredicate("\(add)bundle.\(count) > 0"),
                                             from: "btm_launch_item_add", to: "btm_launch_item_remove")
        XCTAssertEqual(moved.cleared, 0)
        XCTAssertEqual(moved.rows, try indicatorPredicate("\(remove)bundle.\(count) > 0"))
        let both = try indicatorPredicate("\(add)bundle.\(count) == \(add)app_bundle.\(count)")
        let keys = PredicateEvent.rewriting(both, from: "btm_launch_item_add", to: "btm_launch_item_remove")
        XCTAssertEqual(keys.cleared, 0)
        XCTAssertEqual(keys.rows, try indicatorPredicate("\(remove)bundle.\(count) == \(remove)app_bundle.\(count)"))
        let rows = try indicatorPredicate("event.exec.args.@count > 0 AND process.ppid == 1")
        let cleared = PredicateEvent.rewriting(rows, from: "exec", to: "close")
        XCTAssertEqual(cleared.cleared, 1)
        XCTAssertEqual(cleared.rows, try indicatorPredicate("process.ppid == 1"))
        let other = PredicateEvent.rewriting(try indicatorPredicate("process.ppid == event.exec.target.ppid"),
                                             from: "exec", to: "close")
        XCTAssertEqual(other.cleared, 1)
        XCTAssertNil(other.rows)
    }

    // MARK: The key lists
    /// The other key's list holds keys of the row's kind alone, without a key `ANY` compares, and with counts for a
    /// number.
    func testTheOtherKeysList() throws {
        let editor = try builderRoundTrip("process.signing_id == 'a'").editor
        let view = try XCTUnwrap(PredicateBuilder.rowViews(in: editor).first)
        view.row.useAnotherKey(true)
        view.refresh()
        XCTAssertEqual(view.otherKeys.choices.scope.kind, .string)
        var offered = view.otherKeys.choices.sections.flatMap(\.choices).map(\.path)
        XCTAssertTrue(offered.contains("process.executable.path"))
        XCTAssertFalse(offered.contains("process.ppid"))
        XCTAssertFalse(offered.contains("event.exec.args"))
        view.row.setKey("process.ppid", event: nil)
        view.row.useAnotherKey(true)
        view.refresh()
        offered = view.otherKeys.choices.sections.flatMap(\.choices).map(\.path)
        XCTAssertTrue(offered.contains("process.pid"))
        XCTAssertTrue(offered.contains("event.exec.args.@count"))
        XCTAssertFalse(offered.contains("process.signing_id"))
    }

    // MARK: The row's view
    /// The operator menu ends in Another Key, in a section of its own, where the operator takes one. Picking it
    /// turns the value into a key chooser, and picking it again, or a value, turns it back.
    func testTheOperatorMenuItem() throws {
        let editor = try builderRoundTrip(#"process.signing_id == "a""#).editor
        let view = try XCTUnwrap(PredicateBuilder.rowViews(in: editor).first)
        let menu = view.operatorMenu
        XCTAssertEqual(menu.itemArray.last?.title, "Another Key")
        XCTAssertTrue(menu.itemArray[menu.itemArray.count - 2].isSeparatorItem)
        XCTAssertEqual(menu.itemArray.last?.state, .off)
        XCTAssertTrue(view.valueView === view.textField)
        pick("Another Key", in: menu)
        XCTAssertTrue(view.row.comparesWithKey)
        XCTAssertTrue(view.valueView === view.otherKeyField)
        XCTAssertFalse(view.otherKeyField.isHidden)
        XCTAssertTrue(view.textField.isHidden)
        XCTAssertEqual(menu.itemArray.last?.state, .on)
        view.otherKeyField.stringValue = "process.executable.path"
        view.controlTextDidChange(Notification(name: NSControl.textDidChangeNotification, object: view.otherKeyField))
        XCTAssertEqual(view.row.value, .key("process.executable.path"))
        editor.reloadPredicate()
        XCTAssertEqual(PredicateBuilder.text(of: editor.objectValue as? NSPredicate),
                       "process.signing_id == process.executable.path")
        pick("Another Key", in: menu)
        XCTAssertFalse(view.row.comparesWithKey)
        XCTAssertTrue(view.valueView === view.textField)
        XCTAssertFalse(view.textField.isHidden)
        XCTAssertTrue(view.otherKeyField.isHidden)
        pick("Another Key", in: menu)
        pick("CONTAINS", in: menu)
        XCTAssertFalse(view.row.comparesWithKey)
        XCTAssertTrue(view.valueView === view.textField)
        XCTAssertFalse(menu.itemArray.contains { $0.title == "Another Key" })
        pick("IN", in: menu)
        XCTAssertFalse(menu.itemArray.contains { $0.title == "Another Key" })
    }

    /// A row on a key `ANY` compares, a check for `nil` and a boolean's menu don't offer Another Key, and a boolean
    /// key compares with a boolean key.
    func testWhereTheMenuItemIsMissing() throws {
        let any = try XCTUnwrap(PredicateBuilder.rowViews(in: try builderRoundTrip(#"ANY event.exec.args == "-c""#)
            .editor).first)
        XCTAssertFalse(any.operatorMenu.itemArray.contains { $0.title == "Another Key" })
        let none = try XCTUnwrap(PredicateBuilder.rowViews(in: try builderRoundTrip("process.signing_id != nil")
            .editor).first)
        XCTAssertFalse(none.operatorMenu.itemArray.contains { $0.title == "Another Key" })
        let flag = try XCTUnwrap(PredicateBuilder.rowViews(in: try builderRoundTrip("process.is_platform_binary == YES")
            .editor).first)
        pick("Another Key", in: flag.operatorMenu)
        XCTAssertTrue(flag.valueView === flag.otherKeyField)
        XCTAssertEqual(flag.otherKeys.choices.scope.kind, .boolean)
    }

    /// Retyping the left key passes through keys of other kinds and keys `ANY` compares, and the other key stays
    /// through them when the key ends on one of its kind. Ending on a key of another kind turns it back to a constant.
    func testRetypingTheLeftKeyKeepsTheOtherKey() throws {
        let editor = try builderRoundTrip("process.ppid == process.pid").editor
        let view = try XCTUnwrap(PredicateBuilder.rowViews(in: editor).first)
        let type = { (key: String) in
            view.keyField.stringValue = key
            view.controlTextDidChange(Notification(name: NSControl.textDidChangeNotification, object: view.keyField))
        }
        let typed = "event.exec.args.@count"
        for end in typed.indices {
            type(String(typed[...end]))
        }
        XCTAssertEqual(view.row.key, typed)
        XCTAssertEqual(view.row.value, .key("process.pid"))
        view.controlTextDidEndEditing(Notification(name: NSControl.textDidEndEditingNotification,
                                                   object: view.keyField))
        XCTAssertEqual(view.row.value, .key("process.pid"))
        editor.reloadPredicate()
        XCTAssertEqual(PredicateBuilder.text(of: editor.objectValue as? NSPredicate),
                       "event.exec.args.@count == process.pid")
        type("event.exec.args")
        XCTAssertTrue(view.row.isAny)
        XCTAssertFalse(view.row.comparesWithKey)
        type("event.exec.args.@count")
        XCTAssertEqual(view.row.value, .key("process.pid"))
        type("process.signing_id")
        XCTAssertFalse(view.row.comparesWithKey)
        XCTAssertEqual(view.row.kind, .string)
    }

    /// - Parameters:
    ///   - title: An item of the menu's.
    ///   - menu: A menu of the row's.
    private func pick(_ title: String, in menu: NSPopUpButton) {
        menu.selectItem(withTitle: title)
        menu.sendAction(menu.action, to: menu.target)
    }

    // MARK: Shipped indicators
    /// Every shipped and default predicate that has a count or compares two keys shows in the builder, which wrote
    /// each as it was, and the XProtect hunting rule that the builder once refused for its counts is one of them.
    func testShippedPredicatesWithCountsAndKeys() throws {
        var names: [String] = []
        for predicate in try shippedPredicates() {
            let parsed = try indicatorPredicate(predicate.text)
            guard predicate.text.contains(".@count") || parsed.hasKeyPathOnTheRight else { continue }
            names.append(predicate.name)
            XCTAssertNil(PredicateBuilder.refusal(of: parsed), predicate.name)
            var mode = PredicateEditorMode(text: predicate.text)
            XCTAssertEqual(mode.mode, .builder, predicate.name)
            let editor = builderEditor()
            XCTAssertTrue(PredicateBuilder.show(mode.loaded, in: editor), predicate.name)
            editor.reloadPredicate()
            XCTAssertNil(mode.edited(editor.objectValue as? NSPredicate), predicate.name)
        }
        XCTAssertTrue(names.contains { $0.localizedCaseInsensitiveContains("xprotect") }, "\(names)")
    }
}


private extension NSPredicate {
    /// Does it compare a key with a key anywhere in it?
    var hasKeyPathOnTheRight: Bool {
        if let comparison = self as? NSComparisonPredicate {
            return comparison.rightExpression.expressionType == .keyPath
        }
        return (self as? NSCompoundPredicate)?.subpredicates.contains {
            ($0 as? NSPredicate)?.hasKeyPathOnTheRight == true
        } ?? false
    }
}
