//
//  IndicatorWindow.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - Windows
/// A rule's window as the editor's Within fields show it: a number and a unit. A number of seconds is shown in the
/// largest of hours, minutes and seconds that holds it whole, so 90 is 90 seconds and 5,400 is 90 minutes, or in the
/// unit a field shows while that unit holds it whole, so 60 typed as seconds stays 60 seconds.
public struct IndicatorWindow: Hashable, Sendable {
    /// The units the Within popup offers, each its seconds.
    public enum Unit: Int, CaseIterable, Sendable {
        case seconds = 1
        case minutes = 60
        case hours = 3_600

        /// - Parameter count: How many.
        /// - Returns: The unit's name for that many, such as "minute" or "minutes".
        public func name(for count: Int) -> String {
            let names = switch self {
            case .seconds: ("second", "seconds")
            case .minutes: ("minute", "minutes")
            case .hours: ("hour", "hours")
            }
            return count == 1 ? names.0 : names.1
        }
    }

    /// How many units.
    public var amount: Int
    /// The unit.
    public var unit: Unit

    /// - Parameters:
    ///   - amount: How many units.
    ///   - unit: The unit.
    public init(amount: Int, unit: Unit) {
        (self.amount, self.unit) = (amount, unit)
    }

    /// - Parameters:
    ///   - seconds: A window in seconds. None is 0 seconds.
    ///   - unit: The unit a field shows it in, kept while it holds the seconds whole. `nil`, or a unit that doesn't
    ///     hold them whole, picks the largest that does.
    public init(seconds: Int, in unit: Unit? = nil) {
        self.unit = unit.flatMap { seconds % $0.rawValue == 0 ? $0 : nil }
            ?? Unit.allCases.last { seconds != 0 && seconds % $0.rawValue == 0 } ?? .seconds
        amount = seconds / self.unit.rawValue
    }

    /// It in words: "1 minute", "2 hours" or "90 seconds".
    public var text: String {
        "\(amount) \(unit.name(for: amount))"
    }

    /// - Parameter limits: The seconds a rule's window may be, such as ``IndicatorSequence/Limits/within``.
    /// - Returns: Its seconds, the nearest the limits allow.
    public func seconds(within limits: ClosedRange<Int>) -> Int {
        let (seconds, overflow) = amount.multipliedReportingOverflow(by: unit.rawValue)
        guard !overflow else { return amount < 0 ? limits.lowerBound : limits.upperBound }
        return min(max(seconds, limits.lowerBound), limits.upperBound)
    }

    /// The amounts a unit allows, for the Within stepper.
    ///
    /// - Parameters:
    ///   - unit: The unit.
    ///   - limits: The seconds a rule's window may be.
    /// - Returns: From the fewest units that reach the lower limit to the most that fit the upper, such as 1 to 24
    ///   hours for a day, and at least one.
    public static func amounts(of unit: Unit, within limits: ClosedRange<Int>) -> ClosedRange<Int> {
        let fewest = max(1, (limits.lowerBound + unit.rawValue - 1) / unit.rawValue)
        return fewest...max(fewest, limits.upperBound / unit.rawValue)
    }
}
