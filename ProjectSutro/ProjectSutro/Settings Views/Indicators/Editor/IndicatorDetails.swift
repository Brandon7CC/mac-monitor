//
//  IndicatorDetails.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/11/26.
//

import SwiftUI
import SutroESFramework


// MARK: - Details
/// The indicator editor's Details: a disclosure row that says the indicator's severity, tactic and table marks in one
/// line while it's folded (``Indicator/detailsSummary``). Unfolded, it holds Severity, the MITRE ATT&CK tactic and
/// technique, how the event tables mark it, and About for a saved indicator. It starts folded for a new indicator and
/// unfolded for a saved one. All but the event tables is the Mac's, and can't be changed while the Mac's indicators
/// can't.
struct IndicatorDetails: View {
    @Binding var indicator: Indicator
    /// May the Mac's indicators be changed? How it marks the tables always may.
    let canChange: Bool
    /// Where the indicator comes from and what it runs on, or `nil` for one that isn't saved yet.
    let about: IndicatorAbout?
    @State private var isExpanded: Bool
    /// Are the About facts unfolded? Folded when the editor opens.
    @State private var showsAbout = false

    /// - Parameters:
    ///   - indicator: The indicator as it's edited.
    ///   - canChange: May the Mac's indicators be changed?
    ///   - about: Where it comes from and what it runs on, or `nil` when it's new.
    init(indicator: Binding<Indicator>, canChange: Bool, about: IndicatorAbout?) {
        (_indicator, self.canChange, self.about) = (indicator, canChange, about)
        _isExpanded = State(initialValue: about != nil)
    }

    var body: some View {
        Section {
            DisclosureGroup(isExpanded: $isExpanded) {
                Group {
                    LabeledContent {
                        SegmentedSwitch(segments: IndicatorSeverity.allCases.map { ($0, $0.name) },
                                        selection: indicator.severity, label: "Severity") { indicator.severity = $0 }
                            .fixedSize()
                    } label: {
                        subtitled("Severity", "Shown with every record it marks")
                    }
                    .help("How closely a match is worth looking at. Every record that lists it says so.")
                    LabeledContent {
                        TacticPicker(tactic: $indicator.tactic).labelsHidden().fixedSize()
                    } label: {
                        subtitled("MITRE ATT&CK tactic", "Groups it in Settings")
                    }
                    TextField("Technique", text: Binding { indicator.technique ?? "" } set: { text in
                        let trimmed = text.trimmingCharacters(in: .whitespaces)
                        indicator.technique = trimmed.isEmpty ? nil : trimmed
                    }, prompt: Text("Optional"))
                    .multilineTextAlignment(.leading)
                }
                .disabled(!canChange)
                eventTables
                if let about { aboutGroup(about) }
            } label: {
                LabeledContent("Details") {
                    if !isExpanded { Text(indicator.detailsSummary).foregroundStyle(.secondary) }
                }
            }
        }
    }

    /// How the event tables mark it, a checkbox each. Each user of the Mac chooses these for themselves.
    private var eventTables: some View {
        LabeledContent {
            HStack(spacing: 14) {
                ForEach(Indicator.TableMarks.each.indices, id: \.self) { position in
                    tableMarkToggle(Indicator.TableMarks.each[position])
                }
            }
            .toggleStyle(.checkbox)
        } label: {
            subtitled("Event tables", "Yours only")
        }
        .help("How the Unified and Process Execution tables mark its events: the row's dot, its symbol "
              + "before the event, and the event's type, or an exec's process name, in its color. None "
              + "leaves its events unmarked, and out of Any indicator, under the Filters button.")
    }

    /// - Parameter about: Where it comes from and what it runs on.
    /// - Returns: About, folded to its summary, with a row for each fact.
    private func aboutGroup(_ about: IndicatorAbout) -> some View {
        DisclosureGroup(isExpanded: $showsAbout) {
            ForEach(about.rows) { row in
                LabeledContent(row.name) {
                    Text(row.value)
                        .font(row.name == "ID" ? .body.monospaced() : .body)
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
            }
        } label: {
            LabeledContent("About") {
                if !showsAbout { Text(about.summary).foregroundStyle(.secondary) }
            }
        }
    }

    /// - Parameters:
    ///   - title: A row's name.
    ///   - subtitle: What it's for, in smaller text under it.
    /// - Returns: The two, as a row's label.
    private func subtitled(_ title: String, _ subtitle: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title)
            Text(subtitle).font(.caption).foregroundStyle(.secondary)
        }
    }

    /// - Parameter each: A table mark, its name and its title (``Indicator/TableMarks/each``).
    /// - Returns: Its checkbox, which marks the tables with it, or not, leaving the others as they are.
    private func tableMarkToggle(_ each: (mark: Indicator.TableMarks, name: String, title: String)) -> some View {
        Toggle(each.title, isOn: Binding {
            indicator.tableMarks.contains(each.mark)
        } set: { isOn in
            if isOn { indicator.tableMarks.insert(each.mark) } else { indicator.tableMarks.remove(each.mark) }
        })
    }
}
