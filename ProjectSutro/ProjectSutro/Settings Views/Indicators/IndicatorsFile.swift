//
//  IndicatorsFile.swift
//  ProjectSutro
//
//  Created by Brandon Dalton on 11/8/26.
//

import SwiftUI
import UniformTypeIdentifiers
import SutroESFramework


// MARK: - Indicators file
/// Indicators as a JSON file to share, for Settings > Indicators' Export and Import (``IndicatorExchange``), with the
/// collections they use.
struct IndicatorsFile: FileDocument {
    static let readableContentTypes: [UTType] = [.json]

    /// The indicators it holds, in order.
    let indicators: [Indicator]
    /// The collections they use, which it carries with them.
    let collections: [IndicatorCollection]

    /// - Parameters:
    ///   - indicators: The indicators to export.
    ///   - set: The Mac's set, whose own collections the file carries those the indicators use of. An indicator that
    ///     names one of the indicators pack's is written with it expanded (``IndicatorSet/exported(_:)``).
    init(_ indicators: [Indicator], set: IndicatorSet = IndicatorSet()) {
        (self.indicators, collections) = set.exported(indicators)
    }

    /// - Parameter configuration: The file to read.
    /// - Throws: ``IndicatorExchange/ImportError`` when it isn't a file of indicators.
    init(configuration: ReadConfiguration) throws {
        guard let data = configuration.file.regularFileContents else { throw CocoaError(.fileReadCorruptFile) }
        let contents = try IndicatorExchange.contents(from: data)
        (indicators, collections) = (contents.indicators, contents.collections.all)
    }

    /// - Parameter configuration: Where it's written.
    /// - Returns: The file, byte for byte as before collections when its indicators use none.
    /// - Throws: The encoder's error.
    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: try IndicatorExchange.data(of: indicators, collections: collections))
    }

    /// The file's name: the one indicator's, or "Indicators".
    var defaultName: String {
        indicators.count == 1 ? indicators[0].name : "Indicators"
    }
}


// MARK: - Import
extension IndicatorsSettingsView {
    /// Read a file Import chose, a regular file of at most 4 MiB, and import it. A Security Extension too old for
    /// what it has is told nothing, and the alert says why. One that replaces collections the Mac has with other
    /// entries waits for `confirm`'s answer (``importContents(_:replacing:into:done:)``).
    ///
    /// - Parameters:
    ///   - result: The file, or why there's none.
    ///   - store: Where it's imported.
    ///   - confirm: Asks whether to replace the collections, with the file read.
    ///   - done: What the import did, or why it couldn't, for its alert.
    static func importFile(_ result: Result<URL, Error>, into store: IndicatorStore,
                           confirm: @escaping (IndicatorExchange.Contents) -> Void,
                           done: @escaping (_ title: String, _ message: String) -> Void) {
        let contents: IndicatorExchange.Contents
        do {
            let url = try result.get()
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            contents = try IndicatorExchange.contents(contentsOf: url)
        } catch {
            return done(importFailed, error.localizedDescription)
        }
        if let refusal = store.engine.refusal(importing: contents) { return done(importFailed, refusal) }
        guard store.replacementQuestion(importing: contents) == nil else { return confirm(contents) }
        importContents(contents, replacing: false, into: store, done: done)
    }

    /// Import a file read, and say what it did.
    ///
    /// - Parameters:
    ///   - contents: The file's indicators and collections.
    ///   - replacing: Replace the Mac's collections of the same names that differ?
    ///   - store: Where it's imported.
    ///   - done: What the import did, or why it couldn't, for its alert.
    static func importContents(_ contents: IndicatorExchange.Contents, replacing: Bool, into store: IndicatorStore,
                               done: @escaping (_ title: String, _ message: String) -> Void) {
        store.importContents(contents, replacing: replacing) { result in
            switch result {
            case .success(let outcome): done(outcome.title, outcome.message)
            case .failure(let error): done(importFailed, error.localizedDescription)
            }
        }
    }

    /// The alert's title when an import fails.
    private static let importFailed = "Couldn't import the file"
}
