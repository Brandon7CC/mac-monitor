//
//  SystemTargetExecProcMetadataView.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 1/17/23.
//

import SwiftUI
import SutroESFramework


// MARK: - Exec event metadata
/// What an `exec` event says: the new process image, its command line, file descriptors, XPC service and audit token,
/// how it's signed, what scanning the script it runs found, and last its environment.
struct SystemTargetExecProcMetadataView: View {
    var selectedMessage: ESMessage

    /// Nothing for an event that's gone, as a Clear's events are while the views let go of them.
    var body: some View {
        if let event = selectedMessage.event.exec {
            EventFactsCard(message: selectedMessage) {
                processFacts(event)
                /// The XProtect rules that matched the script the exec runs, when any did: below the facts that name
                /// the script.
                if let scan = event.yara_scan, scan.matched {
                    XProtectScanBox(scan: scan)
                }
                codeSigningFacts(event)
                /// A new event starts its environment unfiltered, showing what differs.
                EnvironmentSection(message: selectedMessage)
                    .id(selectedMessage.objectID)
            }
        }
    }

    /// The script the exec runs: the one its record names, or for an applet's stub, which names none, the applet's
    /// main.scpt its scan read. Only an applet's exec has a scan and no script.
    ///
    /// - Parameter event: The exec.
    /// - Returns: The script's path, or `nil` without one.
    private func script(_ event: ESProcessExecEvent) -> String? {
        event.resolved_script_path
            ?? (event.yara_scan == nil ? nil : AppletScript.path(ofBundleExecutable: event.target.executable?.path))
    }

    /// The new process image's name: its path's last component.
    ///
    /// - Parameter event: The exec.
    /// - Returns: The name, or "" without a path.
    private func processName(_ event: ESProcessExecEvent) -> String {
        (event.target.executable?.path ?? "").lastPathComponent
    }

    /// The new process image: when it started, its user, its name and IDs, its path, command line, executable age,
    /// script, where it was downloaded from, working directory, TTY, file descriptors, XPC service name and audit
    /// tokens.
    ///
    /// - Parameter event: The exec.
    /// - Returns: The facts, in two boxes.
    @ViewBuilder
    private func processFacts(_ event: ESProcessExecEvent) -> some View {
        FactsBox {
            ScrollView(.horizontal) {
                /// The target row may be shared: its age is the exec's.
                ProcessStartFacts(process: event.target, ageText: event.targetAgeText)
            }
            HStack {
                Label("**User:**", systemImage: "person.fill")
                UserFact(process: event.target)
            }
        }

        FactsBox {
            ScrollView(.horizontal) {
                ProcessIDFacts(process: event.target, name: processName(event)) {
                    Fact("Session", String(event.target.session_id))
                    // MARK: Launched-by parent and group leader
                    AdditionalProcMetadataView(selectedMessage: selectedMessage)
                }
            }

            FactRow(name: "Process path", value: event.target.executable?.path ?? "")
            FactRow(name: "Command line", value: event.command_line ?? "", stacked: true)

            // MARK: Executable age
            if let age = event.executableAgeText {
                HStack {
                    Text("\u{2022} **Executable age:**")
                    GroupBox {
                        Label("\(age) old at exec",
                              systemImage: event.isNewExecutable ? "clock.badge.exclamationmark" : "clock")
                            .foregroundStyle(event.isNewExecutable ? .orange : .primary)
                    }
                }
            }

            if let script = script(event) {
                FactRow(name: "Script", value: script, stacked: true)
            }
            if let origins = event.where_froms, !origins.isEmpty {
                FactRow(name: "Download origin", value: origins.joined(separator: "\n"), stacked: true)
            }
            if let cwdPath = event.cwd?.path, cwdPath.count > 1 {
                FactRow(name: "CWD", value: cwdPath, stacked: true)
            }
            if let ttyPath = event.target.tty?.path {
                FactRow(name: "TTY", value: ttyPath)
            }
            if let serviceName = event.xpcServiceName {
                FactRow(name: "XPC service name", value: serviceName)
            }
            AuditTokenFacts(process: event.target)
            fileDescriptorFacts(event)
        }
    }

    /// The exec's file descriptors in a table (``FileDescriptor/groups(_:)``): a line for each type and for each
    /// pipe, with the standard streams named. A note follows when a higher descriptor is open than any listed.
    ///
    /// - Parameter event: The exec.
    /// - Returns: The facts, or nothing before message version 4, which added the descriptors.
    @ViewBuilder
    private func fileDescriptorFacts(_ event: ESProcessExecEvent) -> some View {
        if selectedMessage.version >= 4 {
            let fds = event.fds
            FactRow(stacked: !fds.isEmpty) {
                if fds.isEmpty {
                    Fact("File descriptors", "None")
                } else {
                    Text("\u{2022} **File descriptors:**")
                    GroupBox {
                        FactsGrid(FileDescriptor.groups(fds), columns:
                            .init("Type") { $0.type },
                            .init("Pipe ID") { $0.pipeID.map(String.init) ?? "" },
                            .init("Descriptors", styled: Self.descriptorList))
                            .huggingValues()
                    }
                }
                if let highest = fds.map(\.fd).max(), event.last_fd > Int64(highest) {
                    Text("not all listed, highest open fd \(event.last_fd)").foregroundStyle(.secondary)
                }
            }
            .help("0 is standard input, 1 standard output, 2 standard error. Endpoint Security gives each "
                  + "descriptor's type and a pipe's ID, no path or address, and may list only some.")
        }
    }

    /// A group's descriptor numbers, with a standard stream's name after its number in the secondary color.
    ///
    /// - Parameter group: The group.
    /// - Returns: The numbers, joined by ", ".
    private static func descriptorList(_ group: FileDescriptorGroup) -> AttributedString {
        var list = AttributedString()
        for (index, number) in group.descriptors.enumerated() {
            list += AttributedString((index == 0 ? "" : ", ") + String(number))
            guard let stream = FileDescriptor.standardStreams[number] else { continue }
            var name = AttributedString(" " + stream)
            name.foregroundColor = .secondary
            list += name
        }
        return list
    }

    /// How the new process image is signed: its code signing type, signing ID, code directory hash, flags, team ID
    /// and certificate chain.
    ///
    /// - Parameter event: The exec.
    /// - Returns: The facts, in a box.
    @ViewBuilder
    private func codeSigningFacts(_ event: ESProcessExecEvent) -> some View {
        FactsBox {
            Label("**Code signing details**", systemImage: "signature")
                .font(.title3)
                .padding([.leading, .top], 5.0)

            FactsBox {
                FactRow(name: "Code signing type",
                        value: event.target.codeSigningTypeLabel(version: selectedMessage.version))

                SigningIDFact(process: event.target)
                if event.target.signing_id.nonEmpty != nil {
                    CDHashFact(process: event.target)
                }

                CodeSigningFlagsFact(flags: event.target.codesigning_flags)

                if let teamID = event.target.team_id.nonEmpty {
                    FactRow(name: "Team ID", value: teamID)
                }

                // MARK: Cert chain
                if !event.certificate_chain.isEmpty {
                    Text("\u{2022} **Certificate chain:**")
                    ScrollView(.horizontal) {
                        VStack(alignment: .leading) {
                            ForEach(event.certificate_chain, id: \.self) { cert in
                                let summary: String = cert.summary
                                let thumbprint: String = cert.thumbprint
                                GroupBox {
                                    HStack {
                                        Label("`\(summary)`", systemImage: "lock.doc")
                                        Image(systemName: "arrow.right")
                                        Label("`\(thumbprint)`", systemImage: "touchid")
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
