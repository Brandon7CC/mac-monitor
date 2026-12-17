//
//  IndicatorRequest.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 11/8/26.
//

import Foundation


// MARK: - Request
/// A request about the Mac's indicator set, from Mac Monitor or `macmonitor`, as JSON over XPC: the one set the
/// Security Extension keeps (``SavedIndicatorSet``) and stamps every captured event with.
///
/// Import and Export happen in the caller: it reads a file into indicators and sends `.add` or `.replace`, or
/// `.setCollections` for a file that carries collections, and writes the indicators of a reply to a file, with the
/// collections they use. The Security Extension only ever reads indicators and collections, never a file or a path
/// to one. Severity, like the rest of an indicator but its view switches, is part of the indicator, so it travels
/// here.
///
/// A signed indicator pack is the one file that crosses: its bytes travel in the request (``pack``), since the
/// Security Extension has to check the signature over exactly them (``IndicatorPackVerifier``).
public struct IndicatorRequest: XPCRequest, Equatable {
    /// The version of requests and replies this Mac Monitor sends and understands.
    public static let currentVersion: Int = 1
    /// The largest request: 6 MiB, which a pack's file of ``IndicatorLimits/maxFileBytes`` fits in. JSON carries it
    /// in base64, a third larger.
    public static let maximumSize: Int = 6 << 20
    /// What the request is, for messages.
    public static let noun = "indicator request"

    /// What to do with the indicator set.
    public enum Operation: String, Codable, CaseIterable, Sendable {
        /// Reply with the set.
        case list
        /// Merge the request's indicators into the set (``IndicatorExchange/merge(_:into:)``): one with an identity
        /// the set has replaces it in its place, and the rest are added at the end. It's how an import, a new
        /// indicator, a Duplicate and the 3.0 import offer arrive.
        case add
        /// Remove the indicators ``IndicatorRequest/ids`` names.
        case remove
        /// Turn the indicators ``IndicatorRequest/ids`` names on or off, as ``IndicatorRequest/enabled`` says.
        case setEnabled
        /// Make the set exactly the request's indicators. A request that brings collections
        /// (``IndicatorRequest/collections``) takes them first, as ``setCollections`` does, in the same change. A
        /// Security Extension older than 3.4 ignores them, so a caller sends them only to 3.4 or later.
        case replace
        /// Make the set the indicators this Security Extension ships, whoever asks: Restore Defaults. The asker
        /// sends none of its own, so a Mac Monitor of another build can't put its list in their place, which would
        /// remove the indicators only this build ships and keep its older rules for the rest as if they were edits.
        case reset
        /// Change the named fields (``IndicatorRequest/fields``) of indicators the set has, by identity, keeping
        /// their place, switch and views. One the set doesn't have is refused, never added, and fields not named
        /// stay as the set has them, so an edit undoes no other writer's change.
        case update
        /// Say what installing a signed pack would do: the reply has the set, its problems and the shipped indicators
        /// as they would be, and nothing changes. A pack that wouldn't be installed is refused as an install would
        /// refuse it. The pack is the one the request brings (``IndicatorRequest/pack``), or without one, the newest
        /// the Security Extension finds on GitHub: then a reply with the set as it stands means there's none newer.
        case checkPack
        /// Install a signed pack as the shipped indicators the set is saved against (``IndicatorBaseline``): the one
        /// the request brings (``IndicatorRequest/pack``), or without one, the newest the Security Extension finds
        /// on GitHub.
        case installPack
        /// Change what the Security Extension does about newer packs to ``IndicatorRequest/mode``.
        case setPackMode
        /// Add the request's collections (``IndicatorRequest/collections``), or put each in place of the one with its
        /// name, and merge its indicators, if it brings any, as ``add`` does, all in one change: how an import with
        /// collections arrives, and a collection someone saves. A collection with the name of a different one is
        /// refused unless the request says to replace it (``IndicatorRequest/replacesCollections``), and one the set
        /// has as it is changes nothing. One that names the collection it was (``IndicatorRequest/collection``)
        /// renames it in the same change, refused while anything uses it. A Security Extension older than 3.4
        /// answers it unsupported.
        case setCollections
        /// Remove the collection ``IndicatorRequest/collection`` names. One an indicator uses is refused, with the
        /// indicators that use it. A Security Extension older than 3.4 answers it unsupported.
        case removeCollection

        /// Is the request about a signed pack to check or install?
        var bringsPack: Bool { self == .checkPack || self == .installPack }
    }

    /// The request's version.
    public var version: Int
    /// What to do.
    public var operation: Operation
    /// The indicators to add, or to replace the set with.
    public var indicators: [Indicator]
    /// The indicators to remove, or turn on or off, by identity.
    public var ids: [UUID]
    /// On or off, for ``Operation/setEnabled``.
    public var enabled: Bool?
    /// The fields an ``Operation/update`` takes from each of the request's indicators.
    public var fields: [Indicator.EditableField]
    /// A signed pack's file, for ``Operation/checkPack`` and ``Operation/installPack``. Without one, the Security
    /// Extension looks on GitHub for the newest.
    public var pack: Data?
    /// What to do about newer packs, for ``Operation/setPackMode``.
    public var mode: IndicatorPackMode?
    /// The sequence of the pack the caller checked, for ``Operation/installPack``: an install that would bring
    /// another release is refused, so what's installed is what was asked about. `nil` installs whatever is newest.
    public var expecting: Int?
    /// The collections to add, or to put in place of those with their names, for ``Operation/setCollections`` and
    /// ``Operation/replace``.
    public var collections: [IndicatorCollection]
    /// The name of the collection to remove, without `$`, for ``Operation/removeCollection``, or the name of the one
    /// the request's collection was, for a rename with ``Operation/setCollections``.
    public var collection: String?
    /// Replace collections with these names that differ, for ``Operation/setCollections`` and ``Operation/replace``,
    /// rather than refuse them?
    public var replacesCollections: Bool

    /// - Parameters:
    ///   - operation: What to do.
    ///   - indicators: The indicators to add, or to replace the set with.
    ///   - ids: The indicators to remove, or turn on or off.
    ///   - enabled: On or off, for ``Operation/setEnabled``.
    ///   - fields: The fields to change, for ``Operation/update``.
    ///   - pack: A signed pack's file, to check or install.
    ///   - mode: What to do about newer packs.
    ///   - expecting: The sequence of the pack the caller checked.
    ///   - collections: The collections to add or replace.
    ///   - collection: The name of the collection to remove, or that a renamed one was.
    ///   - replacesCollections: Replace collections with these names that differ?
    public init(_ operation: Operation, indicators: [Indicator] = [], ids: [UUID] = [], enabled: Bool? = nil,
                fields: [Indicator.EditableField] = [], pack: Data? = nil, mode: IndicatorPackMode? = nil,
                expecting: Int? = nil, collections: [IndicatorCollection] = [], collection: String? = nil,
                replacesCollections: Bool = false) {
        version = Self.currentVersion
        self.operation = operation
        self.indicators = indicators
        self.ids = ids
        self.enabled = enabled
        self.fields = fields
        self.pack = pack
        self.mode = mode
        self.expecting = expecting
        self.collections = collections
        self.collection = collection
        self.replacesCollections = replacesCollections
    }

    /// Read the version, then the operation as a name, so a newer request is reported as unsupported rather than as
    /// malformed. Every indicator and collection has to decode (``Indicator/init(from:)``), within its field limits.
    /// Fields are read by name, so one a newer Mac Monitor added is unsupported too.
    ///
    /// - Parameter decoder: The decoder.
    /// - Throws: ``XPCRequestError`` for a version below 1 or newer than this build's, an unknown operation or field,
    ///   or a `DecodingError`.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        (version, operation) = try Self.header(of: container, version: .version, name: .operation)
        indicators = try container.decodeIfPresent([Indicator].self, forKey: .indicators) ?? []
        ids = try container.decodeIfPresent([UUID].self, forKey: .ids) ?? []
        enabled = try container.decodeIfPresent(Bool.self, forKey: .enabled)
        fields = try (container.decodeIfPresent([String].self, forKey: .fields) ?? []).map { name in
            guard let field = Indicator.EditableField(rawValue: name) else {
                throw XPCRequestError.unsupported("This Security Extension doesn't know the field “\(name)”.")
            }
            return field
        }
        pack = try container.decodeIfPresent(Data.self, forKey: .pack)
        mode = try container.decodeIfPresent(String.self, forKey: .mode).map { name in
            guard let mode = IndicatorPackMode(rawValue: name) else {
                throw XPCRequestError.unsupported("This Security Extension doesn't know the mode “\(name)”.")
            }
            return mode
        }
        expecting = try container.decodeIfPresent(Int.self, forKey: .expecting)
        collections = try container.decodeIfPresent([IndicatorCollection].self, forKey: .collections) ?? []
        collection = try container.decodeIfPresent(String.self, forKey: .collection)
        replacesCollections = try container.decodeIfPresent(Bool.self, forKey: .replacesCollections) ?? false
    }

    /// Why some JSON isn't an indicator request: where, and what.
    ///
    /// - Parameter error: The decoding error.
    /// - Returns: Such as ": “indicators.2.name” is missing", or an indicator's own reason for a field past its
    ///   limit.
    public static func invalidReason(_ error: Error) -> String {
        guard case DecodingError.dataCorrupted(let context)? = error as? DecodingError,
              !context.codingPath.isEmpty else { return ": \(MuteFile.reason(error))" }
        let location = context.codingPath.map { $0.intValue.map(String.init) ?? $0.stringValue }
            .joined(separator: ".")
        return ": “\(location)”: \(context.debugDescription)"
    }
}


// MARK: - Reply
/// The Security Extension's answer to an ``IndicatorRequest``: always the set as it stands after the request.
public struct IndicatorReply: XPCReply, Equatable {
    /// How the request went: as for the saved mute set. ``MuteReply/Status/readOnly`` here means a newer Mac Monitor
    /// wrote the set, and nothing may change it, Restore Defaults included.
    public typealias Status = MuteReply.Status

    /// An indicator the Security Extension keeps but can't run, and why.
    public struct Problem: Codable, Equatable, Sendable {
        /// The indicator's identity.
        public var id: UUID
        /// Why, as Settings shows it after "Not run by the Security Extension: ".
        public var reason: String

        /// - Parameters:
        ///   - id: The indicator's identity.
        ///   - reason: Why it can't run.
        public init(id: UUID, reason: String) {
            self.id = id
            self.reason = reason
        }
    }

    /// The reply's version.
    public var version: Int = IndicatorRequest.currentVersion
    /// How the request went.
    public var status: Status
    /// Did the set change?
    public var changed: Bool = false
    /// The set after the request, in order, each as the Security Extension resolved it.
    public var indicators: [Indicator]
    /// The indicators in the set the Security Extension can't run, in the set's order.
    public var problems: [Problem] = []
    /// Why the request was refused or invalid, as a sentence.
    public var failure: String?
    /// Something to tell the user about the set: it was recovered from a damaged file, or is read-only.
    public var notice: String?
    /// What the caller may do with the set, or `nil` if the Security Extension didn't say (or said something this
    /// build doesn't know).
    public var access: MuteAccess?
    /// Can nobody change the set? A newer Mac Monitor saved it, or it can't be kept: every change is refused, Restore
    /// Defaults included, whatever ``access`` says.
    public var readOnly: Bool = false
    /// Which release the shipped indicators are, and whether the build links them in or a pack was installed since.
    /// `nil` from a Security Extension older than 3.2, whose shipped indicators are its build's.
    public var pack: IndicatorPackStatus?
    /// The shipped indicators the set is saved against, in order: what Restore Defaults brings back, and what an
    /// indicator is edited from. `nil` from a Security Extension older than 3.2.
    public var baseline: [Indicator]?
    /// What the release says, on GitHub, of the pack a check looked at there. Unlike the pack, it isn't signed, so
    /// it's shown as text and nothing more. `nil` for every other reply, and when the release says nothing.
    public var notes: String?
    /// The release whose indicator engine the Security Extension that answered is (``Indicator/engineVersion``), so
    /// a caller knows which kinds of rule it runs (``runs(_:)``). Every reply this build makes says its own. `nil`
    /// from a Security Extension older than 3.4, which doesn't say.
    public var engine: ReleaseVersion? = Indicator.engineVersion
    /// The Mac's collections, in name order, which the set's predicates name as `$name`. `nil` from a Security
    /// Extension older than 3.4, which has none.
    public var collections: [IndicatorCollection]?
    /// The names of the saved collections this build can't read, kept as they were saved, in name order: a newer
    /// build's, or one past a limit. A collection with one of these names replaces it, and removing one by name takes
    /// it out. `nil` from a Security Extension older than 3.4, and from one that keeps none.
    public var unreadableCollections: [String]?
    /// The collections of the shipped indicators' pack, in name order, which a Mac that has the pack has built in
    /// (``IndicatorBaseline/collections``). `nil` from a Security Extension older than 3.4, and for a build's own
    /// indicators, which have none.
    public var builtInCollections: [IndicatorCollection]?

    /// - Parameters:
    ///   - status: How the request went.
    ///   - changed: Did the set change?
    ///   - indicators: The set after the request.
    ///   - problems: The indicators the Security Extension can't run.
    ///   - failure: Why the request was refused or invalid.
    ///   - notice: Something to tell the user about the set.
    ///   - access: What the caller may do.
    ///   - readOnly: Can nobody change the set?
    ///   - pack: Which release the shipped indicators are.
    ///   - baseline: The shipped indicators the set is saved against.
    ///   - collections: The Mac's collections.
    ///   - unreadableCollections: The names of the saved collections this build can't read.
    ///   - builtInCollections: The collections of the shipped indicators' pack.
    public init(status: Status, changed: Bool = false, indicators: [Indicator], problems: [Problem] = [],
                failure: String? = nil, notice: String? = nil, access: MuteAccess? = nil, readOnly: Bool = false,
                pack: IndicatorPackStatus? = nil, baseline: [Indicator]? = nil,
                collections: [IndicatorCollection]? = nil, unreadableCollections: [String]? = nil,
                builtInCollections: [IndicatorCollection]? = nil) {
        self.status = status
        self.changed = changed
        self.indicators = indicators
        self.problems = problems
        self.failure = failure
        self.notice = notice
        self.access = access
        self.readOnly = readOnly
        self.pack = pack
        self.baseline = baseline
        self.collections = collections
        self.unreadableCollections = unreadableCollections
        self.builtInCollections = builtInCollections
    }
}


extension IndicatorReply {
    /// Everything but the version and status may be missing, an unknown status reads as ``Status/unsupported``, an
    /// unknown access as none, a missing `readOnly` as `false`, and an indicator, problem or collection that doesn't
    /// read is left out, so a newer Security Extension's reply still reads. A pack status, an engine or a list of
    /// unreadable collections that doesn't read is none.
    ///
    /// - Parameter decoder: The decoder.
    /// - Throws: A `DecodingError` for a missing version or status.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        version = try container.decode(Int.self, forKey: .version)
        status = try container.decode(Status.self, forKey: .status)
        changed = (try? container.decodeIfPresent(Bool.self, forKey: .changed)) ?? false
        indicators = ((try? container.decodeIfPresent([Lossy<Indicator>].self, forKey: .indicators)) ?? [])
            .compactMap(\.value)
        problems = ((try? container.decodeIfPresent([Lossy<Problem>].self, forKey: .problems)) ?? [])
            .compactMap(\.value)
        failure = try? container.decodeIfPresent(String.self, forKey: .failure)
        notice = try? container.decodeIfPresent(String.self, forKey: .notice)
        access = (try? container.decodeIfPresent(String.self, forKey: .access)).flatMap { $0 }
            .flatMap(MuteAccess.init(rawValue:))
        readOnly = (try? container.decodeIfPresent(Bool.self, forKey: .readOnly)) ?? false
        pack = try? container.decodeIfPresent(IndicatorPackStatus.self, forKey: .pack)
        baseline = (try? container.decodeIfPresent([Lossy<Indicator>].self, forKey: .baseline))?.compactMap(\.value)
        notes = try? container.decodeIfPresent(String.self, forKey: .notes)
        engine = try? container.decodeIfPresent(ReleaseVersion.self, forKey: .engine)
        collections = (try? container.decodeIfPresent([Lossy<IndicatorCollection>].self, forKey: .collections))?
            .compactMap(\.value)
        unreadableCollections = try? container.decodeIfPresent([String].self, forKey: .unreadableCollections)
        builtInCollections = (try? container.decodeIfPresent([Lossy<IndicatorCollection>].self,
                                                             forKey: .builtInCollections))?.compactMap(\.value)
    }
}


extension IndicatorReply {
    /// The shipped indicators by identity: the Security Extension's (``baseline``), or this build's when it's older
    /// than 3.2 and sent none.
    public var shipped: [UUID: Indicator] {
        baseline.map(Indicator.byID) ?? CompiledIndicators.shippedDefaults
    }

    /// The release whose rules the Security Extension that answered runs: the ``engine`` it says, or for one older
    /// than 3.4, which doesn't say, 3.2 when it sends its shipped indicators (``baseline``), as 3.2 and 3.3 do, and
    /// 3.1 when it doesn't.
    public var engineRelease: ReleaseVersion {
        engine ?? ReleaseVersion(3, baseline == nil ? 1 : 2, 0)
    }

    /// Does the Security Extension that answered run a kind of rule? One older than 3.4 runs a sequence when it's 3.2
    /// or 3.3, and never a threshold (``engineRelease``). One that can't run a rule's kind refuses it as a kind that
    /// needs a newer Mac Monitor, which reads as if the caller were the old one.
    ///
    /// - Parameter kind: The kind of rule.
    /// - Returns: Whether it runs rules of that kind.
    public func runs(_ kind: Indicator.Rule.Kind) -> Bool {
        engineRelease >= kind.since
    }

    /// Does the Security Extension that answered keep collections? One older than 3.4 answers a change to them
    /// unsupported, and can't run an indicator that names one.
    public var runsCollections: Bool {
        engineRelease >= IndicatorCollections.since
    }
}


// MARK: - Lossy elements
/// An array element that's kept when it decodes and left out when it doesn't, so one a newer peer added doesn't fail
/// the whole array.
struct Lossy<Value: Decodable>: Decodable {
    /// The element, or `nil` when it didn't decode.
    let value: Value?

    /// - Parameter decoder: The element's decoder.
    init(from decoder: Decoder) {
        value = try? Value(from: decoder)
    }
}
