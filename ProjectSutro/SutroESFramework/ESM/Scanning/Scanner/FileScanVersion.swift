//
//  FileScanVersion.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 11/24/26.
//

import Foundation


// MARK: - One version of a file
/// One version of a file, by its stat: device, inode, size, modification time and change time.
///
/// The change time is part of it. A writer can put a file's old modification time back after rewriting it (`touch -r`,
/// `futimes`), which leaves the size and modification time of the old version, but not its change time, which user
/// space can't set. Without it a rewrite would be answered with the old version's result.
struct FileScanVersion: Hashable, Sendable {
    let device: Int32
    let inode: UInt64
    let size: Int64
    let modified: timespec
    let changed: timespec

    /// - Parameter info: An event's stat of the file.
    init(_ info: stat) {
        device = info.st_dev
        inode = info.st_ino
        size = info.st_size
        modified = info.st_mtimespec
        changed = info.st_ctimespec
    }

    static func == (left: FileScanVersion, right: FileScanVersion) -> Bool {
        left.device == right.device && left.inode == right.inode && left.size == right.size
            && left.modified.tv_sec == right.modified.tv_sec && left.modified.tv_nsec == right.modified.tv_nsec
            && left.changed.tv_sec == right.changed.tv_sec && left.changed.tv_nsec == right.changed.tv_nsec
    }

    func hash(into hasher: inout Hasher) {
        hasher.combine(device)
        hasher.combine(inode)
        hasher.combine(size)
        hasher.combine(modified.tv_sec)
        hasher.combine(modified.tv_nsec)
        hasher.combine(changed.tv_sec)
        hasher.combine(changed.tv_nsec)
    }
}


// MARK: - Results remembered
/// The results of the latest scans, by version, so another session's lane or a rename after a close gets the answer
/// without a second scan. Bounded: once full, the oldest half is forgotten.
///
/// **Threading:** not thread-safe. ``FileScanner`` keeps it under its lock.
struct FileScanMemory {
    /// The most results kept.
    let capacity: Int
    private var results: [FileScanVersion: YaraScan] = [:]
    private var order: [FileScanVersion] = []

    /// - Parameter capacity: The most results kept.
    init(capacity: Int) {
        self.capacity = max(capacity, 2)
    }

    /// The result for a version, if it's remembered.
    ///
    /// - Parameter version: The version.
    /// - Returns: The result.
    func result(for version: FileScanVersion) -> YaraScan? {
        results[version]
    }

    /// Remember a version's result, forgetting the oldest half once full.
    ///
    /// - Parameters:
    ///   - result: The result.
    ///   - version: The version.
    mutating func remember(_ result: YaraScan, for version: FileScanVersion) {
        if results.updateValue(result, forKey: version) == nil { order.append(version) }
        guard order.count > capacity else { return }
        let forgotten = order.prefix(order.count - capacity / 2)
        forgotten.forEach { results.removeValue(forKey: $0) }
        order.removeFirst(forgotten.count)
    }

    /// Forget everything.
    mutating func removeAll() {
        results.removeAll()
        order.removeAll()
    }

    /// How many results are remembered.
    var count: Int { results.count }
}
