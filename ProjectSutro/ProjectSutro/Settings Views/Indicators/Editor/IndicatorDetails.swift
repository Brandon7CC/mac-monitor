//
//  IndicatorDetails.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 12/11/26.
//

import SwiftUI
import SutroESFramework


// MARK: - Details
/// The indicator editor's Details, right under its header and always open: Severity, the MITRE ATT&CK tactic and
/// technique, and how the event tables mark it. All but the event tables is the Mac's, and can't be changed while the
/// Mac's indicators can't.
struct IndicatorDetails: View {
    @Binding var indicator: Indicator
    /// May the Mac's indicators be changed? How it marks the tables always may.
    let canChange: Bool

    var body: some View {
        Section {
            Group {
                LabeledContent("Severity") {
                    SegmentedSwitch(segments: IndicatorSeverity.allCases.map { ($0, $0.name) },
                                    selection: indicator.severity, label: "Severity") { indicator.severity = $0 }
                        .fixedSize()
                }
                .help("How closely a match is worth looking at. Every record that lists it says so.")
                .firstInCard()
                LabeledContent("MITRE ATT&CK tactic") {
                    TacticPicker(tactic: $indicator.tactic).labelsHidden().fixedSize()
                }
                .help("Groups it in Settings.")
                TextField("Technique", text: Binding { indicator.technique ?? "" } set: { text in
                    let trimmed = text.trimmingCharacters(in: .whitespaces)
                    indicator.technique = trimmed.isEmpty ? nil : trimmed
                }, prompt: Text("T1204.002"))
                .help("The MITRE ATT&CK technique, if any.")
            }
            .disabled(!canChange)
            eventTables
        } header: {
            Text("Details").firstInCard()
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
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                Text("Event tables")
                Text("Yours only").font(.caption).foregroundStyle(.secondary)
            }
        }
        .help("How the Unified and Process Execution tables mark its events: the row's dot, its symbol "
              + "before the event, and the event's type, or an exec's process name, in its color. None "
              + "leaves its events unmarked, and out of Any indicator, under the Filters button.")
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


// MARK: - About
/// The indicator editor's last section, for a saved indicator: where it comes from and what it runs on, folded to
/// its summary as the editor opens.
struct IndicatorAboutSection: View {
    /// Where it comes from and what it runs on.
    let about: IndicatorAbout
    /// Are the facts unfolded?
    @State private var isExpanded = false

    var body: some View {
        Section {
            DisclosureGroup(isExpanded: $isExpanded) {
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
                    if !isExpanded { Text(about.summary).foregroundStyle(.secondary) }
                }
                .firstInCard()
            }
        }
    }
}
