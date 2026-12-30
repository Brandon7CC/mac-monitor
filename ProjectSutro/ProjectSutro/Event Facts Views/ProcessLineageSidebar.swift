//
//  ProcessLineageSidebar.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 10/5/26.
//

import SwiftUI
import SutroESFramework


// MARK: - Process tree sidebar
/// Event Facts' sidebar: the selected event's process tree, by Unix parents or by launched-by parents, as chosen in
/// the View menu or in Settings > General (``ProcessLineageMode``). It follows a change at once, and its
/// header names the choice. Each process is a ``ProcessLineageRow`` on a rail, with its pid, user and signer.
/// Choosing a row shows that event.
struct ProcessLineageSidebar: View {
    @Environment(\.openWindow) private var openEventFacts
    /// Which parents the tree follows.
    @AppStorage(ProcessLineageMode.storageKey) private var mode = ProcessLineageMode.defaultMode
    /// The indicators whose dots the rows show.
    @ObservedObject private var indicators = IndicatorStore.shared
    
    /// The event Event Facts shows.
    @Binding var selection: ESMessage?
    
    var body: some View {
        if let selected = selection {
            switch mode {
            case .unix: unixTree(of: selected)
            case .launchedByParent: launchedByParentTree(of: selected)
            }
        }
    }
    
    /// The tree's first row: how many processes it shows, and under that which parents it follows, so the tree says
    /// which it is when the View menu or Settings changes it. VoiceOver reads the two as one element. The tooltip
    /// says where to change it.
    ///
    /// - Parameter count: The processes the tree shows, the selected event's included.
    /// - Returns: The row.
    private func subtreeHeader(count: Int) -> some View {
        VStack(alignment: .leading) {
            Text("Subtree: `\(count)`")
                .font(.headline)
            Text(mode.title)
                .font(.subheadline)
        }
        .foregroundStyle(.secondary)
        .accessibilityElement(children: .combine)
        .help("\(mode.explanation) Change it in the View menu or in Settings > General.")
    }
    
    
    // MARK: Unix parents
    /// The selected event's ancestors, nearest first. Forks are left out. A fork is usually followed by an exec of the
    /// same process, and a fork that never execs runs its parent's program.
    ///
    /// - Parameter event: The selected event.
    /// - Returns: Its process tree, looked up in the store.
    private func procTree(for event: ESMessage) -> [ESMessage] {
        CoreDataController.shared.getProcTree(targetEvent: event).filter {
            $0.event_type != ESMessage.forkEventType
        }
    }
    
    /// The process tree by Unix parents.
    ///
    /// - Parameter selected: The selected event.
    /// - Returns: Its ancestors from the farthest, then the event.
    private func unixTree(of selected: ESMessage) -> some View {
        /// One lookup per update: the tree is read for every row below.
        let tree = procTree(for: selected)
        return List(selection: $selection) {
            subtreeHeader(count: tree.count + 1)
            Divider()
            ForEach(Array(tree.reversed().enumerated()), id: \.element) { index, message in
                eventRow(message, systemImage: "arrow.turn.down.right", relation: "Unix parent",
                         help: "The Unix parent of the process below", joinsAbove: index > 0)
            }
            focalRow(selected, joinsAbove: !tree.isEmpty)
        }
    }
    
    
    // MARK: Launched-by parents
    /// The process tree by launched-by parents. Each parent's node has the symbol of the source that names it the
    /// launched-by parent of the row below, and gives VoiceOver the source's name. A parent the trace doesn't have is a
    /// dimmed row that can't be chosen.
    ///
    /// - Parameter selected: The selected event.
    /// - Returns: Its process's launched-by parents from the farthest. For an event that didn't create a process, the
    ///   process that caused it, as in the Unix tree, then the event.
    private func launchedByParentTree(of selected: ESMessage) -> some View {
        let container = CoreDataController.shared
        /// One lookup per update.
        let steps = container.lineage.launchedByParents(of: selected)
        let origin = selected.createsProcess ? nil : container.findParentProc(message: selected)
        return List(selection: $selection) {
            subtreeHeader(count: steps.count + (origin == nil ? 1 : 2))
            Divider()
            ForEach(Array(steps.enumerated().reversed()), id: \.offset) { offset, step in
                launchedByParentRow(step, joinsAbove: offset < steps.count - 1)
            }
            if let origin {
                eventRow(origin, systemImage: "arrow.turn.down.right", relation: "Caused this event",
                         help: "The process that caused this event", joinsAbove: !steps.isEmpty)
            }
            focalRow(selected, joinsAbove: !steps.isEmpty || origin != nil)
        }
    }
    
    /// A launched-by parent's row: its event when the trace has it, else what the answer says about it.
    ///
    /// - Parameters:
    ///   - step: The step.
    ///   - joinsAbove: Is there a row above it?
    /// - Returns: The row.
    @ViewBuilder
    private func launchedByParentRow(_ step: LaunchedByParentStep, joinsAbove: Bool) -> some View {
        let answer = step.launchedByParent
        let source = answer.source
        let job = answer.launchd_job.map { " The process below runs as the launchd job \($0.label)." } ?? ""
        let help = "Launched by parent of the process below (\(source.title)).\(job)"
        if let event = step.event {
            eventRow(event, systemImage: source.symbolName, relation: source.title, help: help, joinsAbove: joinsAbove)
        } else {
            let isLaunchd = answer.isLaunchd
            let process = answer.pid.map { " It's pid \($0)\(step.path.map { " at \($0)" } ?? "")." } ?? ""
            let (name, detail) = missingTitle(step)
            ProcessLineageRow(name: name, detail: detail, systemImage: source.symbolName,
                              style: isLaunchd ? .launchd : .missing, joinsAbove: joinsAbove)
                .help(isLaunchd ? help : "\(help)\(process) Its exec isn't in this trace.")
                .accessibilityValue(Text(isLaunchd ? source.title : "\(source.title), not in this trace"))
        }
    }
    
    
    // MARK: Rows
    /// A row for an event, which can be chosen or opened in a new window.
    ///
    /// - Parameters:
    ///   - event: The event.
    ///   - systemImage: The node's symbol.
    ///   - relation: How the row relates to the row below, for VoiceOver: the symbol only shows it.
    ///   - help: The row's tooltip.
    ///   - joinsAbove: Is there a row above it?
    /// - Returns: The row.
    private func eventRow(_ event: ESMessage, systemImage: String, relation: String, help: String,
                          joinsAbove: Bool) -> some View {
        let process = process(of: event)
        return ProcessLineageRow(name: ProcessHelpers.getTargetProcessName(message: event), detail: detail(of: process),
                                 systemImage: systemImage, style: .event,
                                 signer: CodeSigningType(rawValue: process.codesigning_type),
                                 marks: indicators.marks(for: event), joinsAbove: joinsAbove)
            .contextMenu {
                Button("Open in new window") {
                    openEventFacts(value: event.id)
                }
            }
            .help(help)
            .accessibilityValue(Text(relation))
            .tag(event)
    }
    
    /// The last row: the event Event Facts shows, tinted with the accent color. Its detail ends with the event's type.
    ///
    /// - Parameters:
    ///   - event: The selected event.
    ///   - joinsAbove: Is there a row above it?
    /// - Returns: The row.
    private func focalRow(_ event: ESMessage, joinsAbove: Bool) -> some View {
        let process = process(of: event)
        let type = event.es_event_type.map { CommandLineEvents.shortName($0).uppercased() }
        return ProcessLineageRow(name: ProcessHelpers.getTargetProcessName(message: event),
                                 detail: detail(of: process, eventType: type), shortDetail: detail(of: process),
                                 systemImage: "scope", style: .focal,
                                 signer: CodeSigningType(rawValue: process.codesigning_type),
                                 marks: indicators.marks(for: event), joinsAbove: joinsAbove, joinsBelow: false)
            .accessibilityValue(Text("This event"))
    }
    
    /// The process a row shows: a fork's child, an exec's target, or else the event's process, as
    /// ``ProcessHelpers/getTargetProcessName(message:)`` names it.
    ///
    /// - Parameter event: The event.
    /// - Returns: The process.
    private func process(of event: ESMessage) -> ESProcess {
        event.event.fork?.child ?? event.event.exec?.target ?? event.process
    }
    
    /// The line under a process's name: its pid and user, and the event's type on the last row.
    ///
    /// - Parameters:
    ///   - process: The process.
    ///   - eventType: The event's short type, such as `EXEC`, on the last row.
    /// - Returns: The line, such as `pid 31514 · quintus`.
    private func detail(of process: ESProcess, eventType: String? = nil) -> String {
        let user = process.euid_human.nonEmpty ?? "uid \(process.euid)"
        return (["pid \(process.pid)", user] + [eventType].compactMap { $0 }).joined(separator: " · ")
    }
    
    /// The name and detail of a launched-by parent that isn't in the trace.
    ///
    /// - Parameter step: The step.
    /// - Returns: Its name, and under it its launchd job or pid.
    private func missingTitle(_ step: LaunchedByParentStep) -> (name: String, detail: String) {
        let answer = step.launchedByParent
        if answer.isLaunchd {
            return ("launchd", answer.launchd_job?.label ?? "pid 1")
        }
        guard let pid = answer.pid else { return ("Launch Services", "No launcher recorded") }
        guard let name = (step.path?.lastPathComponent).nonEmpty else {
            return ("pid \(pid)", "Not in this trace")
        }
        return (name, "pid \(pid) · not in this trace")
    }
}
