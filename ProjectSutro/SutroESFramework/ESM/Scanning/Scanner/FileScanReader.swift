//
//  FileScanReader.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 11/24/26.
//

import Foundation


// MARK: - Reading a file to scan
/// Reads all of a written file for a scan, held to the event's version of it and to what its writer could read, as a
/// file type's read is (``FileTypeReader``).
///
/// The file is opened as ``FileTypeReader`` opens one: no symbolic link anywhere on its path, and the open file's
/// device and inode must be the event's. It must still have the event's size, so a file that grew or shrank since is
/// left to the close of that write. Its change time isn't compared: renaming a file into place, as an installer does
/// with a temporary file right after its close, changes it and nothing in the file. Nor is its modification time: a
/// tool that extracts an archive (`unzip`, `ditto`, `tar`) closes each file and then sets its time back to the
/// archive's, with no close after, so the file is read as it now is, and the read says which version that was. A file
/// written again at the same size closes again, and that close is scanned too. Its bytes are read with `pread` under
/// the no access time, no download policy (``ReadingThreadPolicy``), never mapped: a mapping updates the access time
/// whatever the policy says.
enum FileScanReader {
    /// What a read gave.
    enum Reading {
        /// The file's bytes, and the open file's `fstat`: the version read.
        case bytes(FileScanBuffer, read: stat)
        /// Why it wasn't read: a ``YaraScan`` status.
        case notRead(String)
    }

    /// Reads a file an event named.
    ///
    /// - Parameters:
    ///   - path: The file's path, as the event names it.
    ///   - info: The event's stat of the file.
    ///   - reader: Who wrote it: the event's process's effective user and group.
    ///   - maxBytes: The largest file read.
    /// - Returns: The bytes, or why they weren't read.
    static func read(_ path: String, stat info: stat, for reader: FileReader, maxBytes: Int) -> Reading {
        guard case .read = FileTypeReader.precheck(info) else { return .notRead(YaraScan.unreadable) }
        guard info.st_size <= off_t(maxBytes) else { return .notRead(YaraScan.tooLarge) }
        return ReadingThreadPolicy.whileReading {
            let descriptor = FileTypeReader.openForReading(path, expecting: info)
            guard descriptor >= 0 else { return .notRead(YaraScan.unreadable) }
            defer { close(descriptor) }
            var opened = stat()
            guard fstat(descriptor, &opened) == 0, opened.st_dev == info.st_dev, opened.st_ino == info.st_ino,
                  opened.st_mode & S_IFMT == S_IFREG else { return .notRead(YaraScan.unreadable) }
            guard opened.st_size == info.st_size else { return .notRead(YaraScan.changed) }
            guard reader.canRead(opened, of: descriptor) else { return .notRead(YaraScan.unreadable) }
            guard let buffer = FileScanBuffer(count: Int(opened.st_size)) else { return .notRead(YaraScan.unreadable) }
            switch buffer.fill(from: descriptor) {
            case .some(true): return .bytes(buffer, read: opened)
            case .some(false): return .notRead(YaraScan.changed)
            case nil: return .notRead(YaraScan.unreadable)
            }
        }
    }
}


// MARK: - A file's bytes
/// Memory for a file's bytes, from `vm_allocate`, so it goes back to the system as soon as the scan is done instead
/// of staying in the extension's heap.
final class FileScanBuffer {
    /// The bytes.
    let pointer: UnsafeMutableRawPointer
    /// How many.
    let count: Int
    /// The pages allocated, at least one.
    private let allocated: vm_size_t

    /// - Parameter count: How many bytes.
    init?(count: Int) {
        let size = vm_size_t(max(count, 1))
        var address: vm_address_t = 0
        guard vm_allocate(mach_task_self_, &address, size, VM_FLAGS_ANYWHERE) == KERN_SUCCESS,
              let pointer = UnsafeMutableRawPointer(bitPattern: UInt(address)) else { return nil }
        self.pointer = pointer
        self.count = count
        allocated = size
    }

    deinit {
        vm_deallocate(mach_task_self_, vm_address_t(UInt(bitPattern: pointer)), allocated)
    }

    /// The bytes, for a scan.
    var bytes: UnsafeRawBufferPointer { UnsafeRawBufferPointer(start: pointer, count: count) }

    /// Fill the buffer from a file's start.
    ///
    /// - Parameter descriptor: The open file.
    /// - Returns: `true` when every byte was read, `false` when the file ended early (it was cut short since), or
    ///   `nil` when a read failed.
    func fill(from descriptor: Int32) -> Bool? {
        var done = 0
        while done < count {
            let read = pread(descriptor, pointer + done, count - done, off_t(done))
            if read < 0, errno == EINTR { continue }
            guard read >= 0 else { return nil }
            guard read > 0 else { return false }
            done += read
        }
        return true
    }
}
