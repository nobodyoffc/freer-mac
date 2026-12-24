import Foundation

/// Encrypted body of a per-main-FID Setting file. Holds every key
/// the main FID manages (itself + watch-only / multisig / servant
/// sub-identities) plus generic state buckets.
///
/// Mac improvement vs. Android `BaseSetting`: only one map keyed by
/// FID, distinguished by ``KeyInfo/kind``, instead of three parallel
/// arrays (`watchedFidList` / `multisigFidList` / `servantFidList`).
/// Querying which sub-identities of a given kind exist is then an
/// O(N) filter, but N is human-scale so the simpler invariant wins.
///
/// Transient runtime services (FudpClient, IM, etc.) live on the
/// runtime ``ActiveSession``, not here. This struct is pure data —
/// safe to JSON round-trip without losing or corrupting state.
public struct Setting: Codable, Equatable, Sendable {

    public var version: Int

    /// The owning main FID. Always present in ``keyInfoMap``.
    public var mainFid: String

    /// Every FID this Setting knows about: the main itself plus
    /// every watch-only / multisig / servant sub-identity.
    public var keyInfoMap: [String: KeyInfo]

    /// Per-Setting generic state bag. JSON values; callers cast on
    /// read. Mirrors Android's `Setting.settingMap`.
    public var settingMap: [String: SettingValue]

    /// Last-known best block height per chain (e.g. "FCH" → 800001).
    /// Helpful for hinting "you're behind by N blocks" UI without
    /// hitting the network.
    public var bestHeightMap: [String: Int64]

    public init(
        version: Int = 1,
        mainFid: String,
        keyInfoMap: [String: KeyInfo] = [:],
        settingMap: [String: SettingValue] = [:],
        bestHeightMap: [String: Int64] = [:]
    ) {
        self.version = version
        self.mainFid = mainFid
        self.keyInfoMap = keyInfoMap
        self.settingMap = settingMap
        self.bestHeightMap = bestHeightMap
    }

    /// Sub-identities of a given kind. The main FID itself is
    /// excluded even if filtered for `.main` — there's only ever one
    /// owning main per Setting and it's at ``mainFid``.
    public func subIdentities(of kind: KeyKind) -> [KeyInfo] {
        keyInfoMap.values
            .filter { $0.fid != mainFid && $0.kind == kind }
            .sorted { $0.fid < $1.fid }
    }

    public var mainKeyInfo: KeyInfo? { keyInfoMap[mainFid] }

    // MARK: - state flags

    /// Whether the user has taken a copy of this main FID's private key.
    /// Same key string Android's `BaseSetting.KEY_PRIKEY_BACKED_UP` writes, so a
    /// Setting that ever travels between the two apps means the same thing in both.
    ///
    /// Unset counts as *not* backed up: a Setting written before this flag existed
    /// belongs to someone who was never asked, and the nudge is cheap while the
    /// silence it replaces is not.
    public static let prikeyBackedUpKey = "prikeyBackedUp"

    public var prikeyBackedUp: Bool {
        get {
            if case .bool(let done) = settingMap[Setting.prikeyBackedUpKey] { return done }
            return false
        }
        set { settingMap[Setting.prikeyBackedUpKey] = .bool(newValue) }
    }

    public static let onboardingSkippedKey = "onboardingSkipped"
    public static let onboardingStartedKey = "onboardingStarted"
    public static let onboardingCompletedKey = "onboardingCompleted"
    public static let onboardingHiddenKey = "onboardingHidden"

    /// Getting-started steps the user chose to leave undone, stored as their
    /// raw names joined by commas. A name this build does not know is dropped
    /// on read rather than failing the whole set.
    public var onboardingSkipped: Set<OnboardingStep> {
        get {
            guard case .string(let joined) = settingMap[Setting.onboardingSkippedKey] else { return [] }
            return Set(joined.split(separator: ",").compactMap { OnboardingStep(rawValue: String($0)) })
        }
        set {
            settingMap[Setting.onboardingSkippedKey] = .string(
                newValue.map(\.rawValue).sorted().joined(separator: ",")
            )
        }
    }

    /// Whether the checklist has ever been shown here with a required step
    /// still open. See ``Onboarding/shouldShow(started:)`` for why an identity
    /// that was already set up never sees it.
    public var onboardingStarted: Bool {
        get {
            if case .bool(let started) = settingMap[Setting.onboardingStartedKey] { return started }
            return false
        }
        set { settingMap[Setting.onboardingStartedKey] = .bool(newValue) }
    }

    /// Whether every step has been seen settled — done or skipped — on a
    /// record the chain answered for. Once set the checklist is gone for
    /// good: at launch the chain has not answered yet, every chain-backed
    /// step reads as unknown, and without this a finished identity would see
    /// the card come back full of unknowns until it does (or for as long as
    /// it is offline). A step that later goes backwards is Settings' to show.
    public var onboardingCompleted: Bool {
        get {
            if case .bool(let completed) = settingMap[Setting.onboardingCompletedKey] { return completed }
            return false
        }
        set { settingMap[Setting.onboardingCompletedKey] = .bool(newValue) }
    }

    /// Whether the user put the checklist away with steps still undone.
    /// Unlike completed it can be taken back from Settings, and it never
    /// hides an open backup: see ``Onboarding/visibleItems(started:hidden:)``.
    public var onboardingHidden: Bool {
        get {
            if case .bool(let hidden) = settingMap[Setting.onboardingHiddenKey] { return hidden }
            return false
        }
        set { settingMap[Setting.onboardingHiddenKey] = .bool(newValue) }
    }
}

/// Tiny JSON-serializable value enum for ``Setting/settingMap``.
/// Avoids depending on a third-party AnyCodable wrapper while still
/// supporting the Android-side state shape (mostly bools and strings).
public enum SettingValue: Codable, Equatable, Sendable {
    case bool(Bool)
    case int(Int64)
    case double(Double)
    case string(String)
    case data(Data)

    public init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if let b = try? c.decode(Bool.self) { self = .bool(b); return }
        if let i = try? c.decode(Int64.self) { self = .int(i); return }
        if let d = try? c.decode(Double.self) { self = .double(d); return }
        if let s = try? c.decode(String.self) { self = .string(s); return }
        if let dt = try? c.decode(Data.self) { self = .data(dt); return }
        throw DecodingError.dataCorruptedError(
            in: c, debugDescription: "SettingValue: unrecognized JSON type"
        )
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        switch self {
        case .bool(let v):   try c.encode(v)
        case .int(let v):    try c.encode(v)
        case .double(let v): try c.encode(v)
        case .string(let v): try c.encode(v)
        case .data(let v):   try c.encode(v)
        }
    }
}
