//
//  StreamSummaryFile.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/8/26.
//

import Foundation
import os


// MARK: - The summary's file
/// The file `macmonitor stream --summary FILE` writes its summary to (``StreamEndSummary``).
///
/// It's opened before the stream starts, so a path that can't be written stops `macmonitor` before anything is
/// streamed, and an existing file is emptied then. The summary is written once, from whichever thread ends
/// `macmonitor` first. A symbolic link, a file with another hard link, and anything but a regular file are refused,
/// so root never writes through a link another user planted and never waits on a FIFO.
///
/// Under `sudo`, root writes only where the user who ran `sudo` could. The file's folder must be theirs, or one
/// anyone may add to, as `/tmp` is. It's reached by its resolved path with no link on the way. A file it creates is
/// given to that user, and an existing file must already be theirs. So `--summary` can't create or empty a file in a
/// folder of root's, such as `/etc`. When root itself ran `sudo`, nothing is checked, as root may write anywhere.
public final class StreamSummaryFile: Sendable {
    /// The path as given.
    public let path: String
    /// The open file. Never closed: `macmonitor` exits soon after writing it.
    private let descriptor: Int32
    /// Has the summary been written?
    private let written = OSAllocatedUnfairLock(initialState: false)

    /// Open or create the file and empty it.
    ///
    /// - Parameters:
    ///   - path: The file's path, relative to the working directory or absolute.
    ///   - owner: Who a file this creates belongs to, or `nil` to leave it to the process's user.
    /// - Throws: ``CommandLineFailure`` with ``CommandLineExit/cantCreate`` if it can't be opened.
    public convenience init(path: String, owner: (uid: uid_t, gid: gid_t)? = nil) throws {
        try self.init(path: path, owner: owner, writesForOwner: geteuid() == 0)
    }

    /// Open or create the file and empty it, checking its folder and file against the owner's rights when it writes
    /// for them. An owner who is root isn't checked, as root may write anywhere.
    ///
    /// - Parameters:
    ///   - path: The file's path, relative to the working directory or absolute.
    ///   - owner: Who a file this creates belongs to, or `nil` to leave it to the process's user.
    ///   - writesForOwner: Does this process write for the owner, as root under `sudo` does?
    /// - Throws: ``CommandLineFailure`` with ``CommandLineExit/cantCreate`` if it can't be opened or is refused.
    init(path: String, owner: (uid: uid_t, gid: gid_t)?, writesForOwner: Bool) throws {
        self.path = path
        let checked = owner.flatMap { writesForOwner && $0.uid != 0 ? $0.uid : nil }
        let folder = try checked.map { try Self.folder(of: path, for: $0) } ?? AT_FDCWD
        defer { if folder != AT_FDCWD { close(folder) } }
        let name = checked == nil ? path : (path as NSString).lastPathComponent
        let created = openat(folder, name, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o644)
        if created >= 0 {
            if let owner { _ = fchown(created, owner.uid, owner.gid) }
            descriptor = created
        } else if errno == EEXIST {
            descriptor = try Self.emptied(path, in: folder, named: name, ownedBy: checked)
        } else {
            throw Self.failure(path, String(cString: strerror(errno)))
        }
    }

    /// Open the folder a file goes in, for a user root writes for. The folder is opened by its resolved path, with no
    /// link anywhere on it, so it can't be swapped for one after it's checked.
    ///
    /// - Parameters:
    ///   - path: The file's path.
    ///   - uid: The user root writes for.
    /// - Returns: The open folder.
    /// - Throws: ``CommandLineFailure`` with ``CommandLineExit/cantCreate`` if it can't be opened, or isn't the
    ///   user's and isn't one anyone may add to (sticky and writable by everyone, as `/tmp` is).
    private static func folder(of path: String, for uid: uid_t) throws -> Int32 {
        guard !path.hasSuffix("/") else { throw failure(path, "it's a folder") }
        let parent = (path as NSString).deletingLastPathComponent
        guard let resolved = realpath(parent.isEmpty ? "." : parent, nil) else {
            throw failure(path, String(cString: strerror(errno)))
        }
        defer { free(resolved) }
        let folder = open(resolved, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW_ANY)
        guard folder >= 0 else { throw failure(path, String(cString: strerror(errno))) }
        var info = stat()
        let read = fstat(folder, &info) == 0
        let isOpenToAll = info.st_mode & S_ISVTX != 0 && info.st_mode & S_IWOTH != 0
        guard read, info.st_uid == uid || isOpenToAll else {
            close(folder)
            throw failure(path, "its folder isn't the user's who ran sudo")
        }
        return folder
    }

    /// Open a file that's already there and empty it.
    ///
    /// It opens without blocking, so a FIFO is refused instead of waited on, and checks the file before emptying it.
    ///
    /// - Parameters:
    ///   - path: The file's path, for errors.
    ///   - folder: Its folder, or `AT_FDCWD`.
    ///   - name: Its name in the folder.
    ///   - uid: Who it must belong to, when root writes for them.
    /// - Returns: The open file, blocking again.
    /// - Throws: ``CommandLineFailure`` with ``CommandLineExit/cantCreate`` if it can't be opened or is refused.
    private static func emptied(_ path: String, in folder: Int32, named name: String, ownedBy uid: uid_t?) throws
        -> Int32 {
        let descriptor = openat(folder, name, O_WRONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        guard descriptor >= 0 else {
            switch errno {
            case ELOOP: throw failure(path, "it's a symbolic link")
            case ENXIO: throw failure(path, "it isn't a regular file")
            default: throw failure(path, String(cString: strerror(errno)))
            }
        }
        var info = stat()
        let refusal: String? =
            if fstat(descriptor, &info) != 0 { String(cString: strerror(errno)) }
            else if info.st_mode & S_IFMT != S_IFREG { "it isn't a regular file" }
            else if info.st_nlink > 1 { "it has another hard link" }
            else if let uid, info.st_uid != uid { "it isn't the user's who ran sudo" }
            else if ftruncate(descriptor, 0) != 0 { String(cString: strerror(errno)) }
            else { nil }
        if let refusal {
            close(descriptor)
            throw failure(path, refusal)
        }
        _ = fcntl(descriptor, F_SETFL, fcntl(descriptor, F_GETFL) & ~O_NONBLOCK)
        return descriptor
    }

    /// The failure for a summary file that can't be written.
    ///
    /// - Parameters:
    ///   - path: The file's path.
    ///   - reason: Why, as the end of a sentence.
    /// - Returns: A ``CommandLineFailure`` with ``CommandLineExit/cantCreate``.
    private static func failure(_ path: String, _ reason: String) -> CommandLineFailure {
        CommandLineFailure(.cantCreate,
                           "The summary file '\(TerminalSafeText.text(path))' can't be written: \(reason).")
    }

    /// The user who ran `sudo`, from its `SUDO_UID` and `SUDO_GID`.
    ///
    /// - Parameter environment: The process's environment.
    /// - Returns: Their user and group IDs, or `nil` when either is missing or isn't a number.
    public static func sudoOwner(in environment: [String: String]) -> (uid: uid_t, gid: gid_t)? {
        guard let uid = environment["SUDO_UID"].flatMap(uid_t.init),
              let gid = environment["SUDO_GID"].flatMap(gid_t.init) else { return nil }
        return (uid, gid)
    }

    /// Write the summary, the first time only.
    ///
    /// - Parameter summary: The summary.
    /// - Returns: `nil` once written, or when it was already written, else the `errno` of the failed write.
    @discardableResult
    public func write(_ summary: StreamEndSummary) -> Int32? {
        written.withLock { written in
            guard !written else { return nil }
            written = true
            return summary.line.writeAll(to: descriptor)
        }
    }
}
