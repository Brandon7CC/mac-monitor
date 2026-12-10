//
//  IndicatorExchange.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 11/8/26.
//

import Foundation


// MARK: - Sharing indicators
/// Indicators as a JSON file to share: Settings > Indicators exports the ones it shows, or one, and imports a file
/// another Mac exported. The file names its format and version, then lists each indicator as Mac Monitor saves it:
///
/// ```json
/// { "format": "com.swiftlydetecting.indicators", "version": 1, "indicators": [ { "name": "...", ... } ] }
/// ```
///
/// A bare array of indicators, or one indicator alone, imports too. Version 2 is what an indicator pack's payload is
/// (``IndicatorPack``): it adds sequences and thresholds, each indicator's `revision` and `minEngine`, and the pack's
/// own `pack` header, which importing ignores. Version 3 adds `collections`, the collections the indicators name, in
/// a file that has some (``Contents``).
public enum IndicatorExchange {
    /// What the file says it is.
    public static let format = "com.swiftlydetecting.indicators"
    /// The newest version of the file this build reads. A newer one isn't read, since its indicators may mean more
    /// than this build knows.
    public static let version = 3

    /// The version a file of some indicators is written as: 1, which Mac Monitor 3.1 reads too, unless one's rule
    /// isn't on one event, such as a sequence or a threshold, or one names the oldest Mac Monitor that can run it,
    /// which 3.1 would run without knowing.
    ///
    /// - Parameter indicators: The file's indicators.
    /// - Returns: 1 or 2.
    public static func version(of indicators: [Indicator]) -> Int {
        indicators.contains { $0.rule.kind != .event || $0.minEngine != nil } ? 2 : 1
    }

    /// Why a file can't be imported.
    public struct ImportError: LocalizedError, Equatable {
        public let message: String
        public var errorDescription: String? { message }

        /// - Parameter message: Why, as a sentence.
        public init(message: String) {
            self.message = message
        }
    }

    /// The file's top level. `collections` is written only when there are some.
    struct File: Codable {
        let format: String
        let version: Int
        let indicators: [Indicator]
        var collections: [IndicatorCollection]? = nil
    }

    /// - Parameter indicators: The indicators, in the order they're listed.
    /// - Returns: The file, at the version its indicators need (``version(of:)``), pretty-printed with its keys
    ///   sorted, so a shared file reads and diffs well.
    /// - Throws: The encoder's error.
    public static func data(of indicators: [Indicator]) throws -> Data {
        try data(of: indicators, collections: [])
    }

    /// - Parameters:
    ///   - indicators: The indicators, in the order they're listed.
    ///   - collections: The collections they name, to carry with them, or none. A file with some is version 3, and
    ///     a file with none is what ``data(of:)`` writes, byte for byte.
    /// - Returns: The file, pretty-printed with its keys sorted, the collections in name order.
    /// - Throws: The encoder's error.
    public static func data(of indicators: [Indicator], collections: [IndicatorCollection]) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        let version = collections.isEmpty ? version(of: indicators) : 3
        let sorted = collections.sorted { $0.name < $1.name }
        return try encoder.encode(File(format: format, version: version, indicators: indicators,
                                       collections: sorted.isEmpty ? nil : sorted))
    }

    /// A file's indicators alone, for an import that doesn't bring collections. One that carries collections is
    /// refused, since its indicators would be matched with the Mac's collections of those names, or none.
    ///
    /// - Parameter data: A file of indicators.
    /// - Returns: Its indicators, in its order.
    /// - Throws: ``ImportError`` when it isn't JSON of indicators, is another format, is a newer version, carries
    ///   collections, or has no indicators.
    public static func indicators(from data: Data) throws -> [Indicator] {
        try indicatorsAlone(in: contents(from: data))
    }

    /// The most bytes a file may have to be imported: the Mac's whole indicator set saved.
    public static let maxFileBytes = IndicatorLimits.maxFileBytes

    /// Read a file someone chose to import, as Settings > Indicators' Import does: a regular file, at most
    /// ``maxFileBytes``, checked before it's read.
    ///
    /// - Parameter url: The file.
    /// - Returns: Its indicators and collections.
    /// - Throws: ``ImportError`` when it isn't a regular file, is too large, or isn't a file of indicators, or the
    ///   error reading it.
    public static func contents(contentsOf url: URL) throws -> Contents {
        let values = try url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
        guard values.isRegularFile == true else { throw ImportError(message: "Only a file can be imported.") }
        let tooLarge = ImportError(message: "The file is over \(maxFileBytes >> 20) MiB, the most Import reads.")
        guard (values.fileSize ?? 0) <= maxFileBytes else { throw tooLarge }
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        let data = try handle.read(upToCount: maxFileBytes + 1) ?? Data()
        guard data.count <= maxFileBytes else { throw tooLarge }
        return try contents(from: data)
    }

    /// Read a file someone chose to import, as ``contents(contentsOf:)`` does, for its indicators alone, as
    /// ``indicators(from:)`` reads them.
    ///
    /// - Parameter url: The file.
    /// - Returns: Its indicators, in its order.
    /// - Throws: ``ImportError`` when it isn't a regular file, is too large, isn't a file of indicators, carries
    ///   collections or has no indicators, or the error reading it.
    public static func indicators(contentsOf url: URL) throws -> [Indicator] {
        try indicatorsAlone(in: contents(contentsOf: url))
    }

    /// - Parameter contents: A file's indicators and collections.
    /// - Returns: Its indicators.
    /// - Throws: ``ImportError`` when it carries collections, or has no indicators.
    private static func indicatorsAlone(in contents: Contents) throws -> [Indicator] {
        guard contents.collections.isEmpty else {
            throw ImportError(message: "The file carries collections, which its indicators alone leave out. Import "
                              + "it with 'macmonitor indicators import' or in Settings > Indicators.")
        }
        guard !contents.indicators.isEmpty else { throw ImportError(message: "The file has no indicators.") }
        return contents.indicators
    }

    /// A file's JSON, with its format and version checked when it names them.
    ///
    /// - Parameter data: A file of indicators.
    /// - Returns: Its JSON, as `JSONSerialization` reads it.
    /// - Throws: ``ImportError`` when it isn't JSON, is another format, or is a newer version.
    static func checkedJSON(_ data: Data) throws -> Any {
        guard let object = try? JSONSerialization.jsonObject(with: data) else {
            throw ImportError(message: "The file isn't JSON.")
        }
        guard isFile(object), let file = object as? [String: Any] else { return object }
        guard file["format"] as? String == format else {
            throw ImportError(message: "The file isn't Mac Monitor indicators.")
        }
        guard let fileVersion = file["version"] as? Int, fileVersion <= version else {
            throw ImportError(message: "The file is from a newer Mac Monitor. Update to import it.")
        }
        return object
    }

    /// - Parameter object: A file's JSON.
    /// - Returns: `true` when it's the file ``data(of:)`` writes, which names its format and lists `indicators`,
    ///   rather than a bare array or one indicator.
    static func isFile(_ object: Any) -> Bool {
        guard let file = object as? [String: Any] else { return false }
        return file["indicators"] != nil || file["format"] != nil
    }

    /// - Parameter decode: Decodes the file's indicators, or its collections.
    /// - Returns: What it decoded.
    /// - Throws: ``ImportError`` naming what's missing or wrong, and whether it's in an indicator or a collection, for
    ///   a decoding error.
    static func decoded<Value>(_ decode: () throws -> Value) throws -> Value {
        /// What a decoding error's path is in.
        func noun(_ context: DecodingError.Context) -> String {
            context.codingPath.first?.stringValue == "collections" ? "A collection" : "An indicator"
        }
        do {
            return try decode()
        } catch let DecodingError.keyNotFound(key, context) {
            throw ImportError(message: "\(noun(context)) in the file has no \(key.stringValue).")
        } catch let DecodingError.typeMismatch(_, context), let DecodingError.valueNotFound(_, context) {
            let path = context.codingPath.filter { $0.intValue == nil }.map(\.stringValue).joined(separator: ".")
            throw ImportError(message: "\(noun(context)) in the file has a value for \(path) that can't be read.")
        } catch let DecodingError.dataCorrupted(context) {
            throw ImportError(message: "\(noun(context)) in the file can't be read: \(context.debugDescription)")
        } catch {
            throw ImportError(message: "The file's indicators can't be read.")
        }
    }

    /// Merge imported indicators into a list: one with an identity already listed replaces it, in its place, and the
    /// rest are added at the end, in the file's order.
    ///
    /// - Parameters:
    ///   - imported: The file's indicators.
    ///   - indicators: The indicators now.
    /// - Returns: The merged list, and how many were added and how many replaced.
    public static func merge(_ imported: [Indicator], into indicators: [Indicator])
        -> (indicators: [Indicator], added: Int, replaced: Int) {
        var merged = indicators, added = 0, replaced = 0
        for indicator in imported {
            if let index = merged.firstIndex(where: { $0.id == indicator.id }) {
                merged[index] = indicator
                replaced += 1
            } else {
                merged.append(indicator)
                added += 1
            }
        }
        return (merged, added, replaced)
    }
}
