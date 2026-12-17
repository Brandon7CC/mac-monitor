//
//  IndicatorRuleDraft+Windows.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - Windows
public extension IndicatorRuleDraft {
    /// A field that shows seconds as a number and a unit (``IndicatorWindow``).
    enum Window: CaseIterable, Hashable, Sendable {
        /// A sequence's Within.
        case sequence
        /// A threshold's Within.
        case threshold
        /// How long a threshold stays quiet once it tags.
        case suppress

        /// The kind it belongs to, whose seeding resets its unit.
        var kind: Kind {
            self == .sequence ? .sequence : .threshold
        }
    }

    /// A sequence's window as its Within field shows it, written back within a sequence's limits. It stays in the
    /// unit shown, so a number typed in it stays in that unit.
    var sequenceWithin: IndicatorWindow {
        get { window(.sequence, sequence.within) }
        set { sequence.within = shown(newValue, in: .sequence, within: IndicatorSequence.Limits.within) }
    }

    /// A threshold's window as its Within field shows it, written back within a threshold's limits, as
    /// ``sequenceWithin`` is.
    var thresholdWithin: IndicatorWindow {
        get { window(.threshold, threshold.within) }
        set { threshold.within = shown(newValue, in: .threshold, within: IndicatorThreshold.Limits.within) }
    }

    /// Whether a threshold stays quiet once it tags, as its Suppress box shows it. Turning it on brings back the
    /// seconds it last had, 5 minutes at first.
    var suppresses: Bool {
        get { threshold.suppress != nil }
        set { threshold.suppress = newValue ? suppressShown : nil }
    }

    /// How long a threshold stays quiet once it tags, as its Suppress field shows it, even while the box is off.
    /// Written back within a threshold's limits, and to the threshold only while the box is on.
    var thresholdSuppress: IndicatorWindow {
        get { window(.suppress, threshold.suppress ?? suppressShown) }
        set {
            suppressShown = shown(newValue, in: .suppress, within: IndicatorThreshold.Limits.suppress)
            if suppresses { threshold.suppress = suppressShown }
        }
    }

    /// - Parameters:
    ///   - field: The field.
    ///   - seconds: Its seconds.
    /// - Returns: The seconds in the unit the field shows, or the largest that holds them whole.
    private func window(_ field: Window, _ seconds: Int) -> IndicatorWindow {
        IndicatorWindow(seconds: seconds, in: windowUnits[field])
    }

    /// Keep the unit a field shows.
    ///
    /// - Parameters:
    ///   - window: What the field shows now.
    ///   - field: The field.
    ///   - limits: The seconds it may be.
    /// - Returns: Its seconds, the nearest the limits allow.
    private mutating func shown(_ window: IndicatorWindow, in field: Window, within limits: ClosedRange<Int>) -> Int {
        windowUnits[field] = window.unit
        return window.seconds(within: limits)
    }
}
