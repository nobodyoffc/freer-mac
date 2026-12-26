import Foundation
import UniformTypeIdentifiers
import FCCore
import FCStorage
import FCTransport

/// One unlocked main FID inside one unlocked Configure. The runtime
/// container that the SwiftUI app shell holds while the user is
/// "logged in." Owns:
///
///   - a back-reference to its parent ``ConfigureSession``
///   - the per-main ``Setting`` (decrypted, in-memory, mutated and
///     re-persisted on every change)
///   - a per-main ``EncryptedKVStore`` for fast-changing cached state
///     (UTXO snapshots, contacts, message logs)
///   - the `liveFid` — what FID the user is *currently operating as*,
///     which may be the main itself or any of its sub-identities
///     (watch-only / multisig / servant) registered in
///     ``Setting/keyInfoMap``.
///
/// **Switching live FID.** Calling ``switchLive(fid:)`` changes which
/// FID the wallet/contact/etc. services act as — without re-auth, no
/// network round-trip. Operations that need a privkey check
/// ``canSign`` first; for watch-only entries the wallet exposes a
/// `buildUnsignedTxInfo` path instead (Phase 8).
public final class ActiveSession {

    public enum Failure: Error, CustomStringConvertible {
        case unknownLive(fid: String)
        case watchOnlyCannotSign(fid: String)
        case cannotReplaceMain(fid: String)
        case masterNeedsMain(live: String)
        case masterIsSelf(fid: String)
        case masterPubkeyMismatch(fid: String, derived: String)
        case masterPubkeyUnknown(fid: String)
        case multisigIncomplete
        case notAMultisigMember(fid: String, group: String)
        case homeUnchanged
        case masterAlreadySet(master: String)
        case underlying(Error)

        public var description: String {
            switch self {
            case .unknownLive(let fid):
                return "ActiveSession: \(fid) is not registered in this Setting"
            case .watchOnlyCannotSign(let fid):
                return "ActiveSession: \(fid) is watch-only — cannot sign or decrypt"
            case .cannotReplaceMain(let fid):
                return "ActiveSession: \(fid) is the main FID — it cannot be replaced by a sub-identity"
            case .masterNeedsMain(let live):
                return "ActiveSession: a master is set for the main FID, but \(live) is live — switch to the main first"
            case .masterIsSelf(let fid):
                return "ActiveSession: \(fid) cannot be its own master"
            case .masterPubkeyMismatch(let fid, let derived):
                return "ActiveSession: that pubkey belongs to \(derived), not \(fid) — refusing to seal a prikey to the wrong party"
            case .masterPubkeyUnknown(let fid):
                return "ActiveSession: \(fid) has never published a pubkey, so there is nothing to encrypt the prikey to"
            case .multisigIncomplete:
                return "ActiveSession: that multisig group has no address — it is missing its members or its m-of-n"
            case let .notAMultisigMember(fid, group):
                return "ActiveSession: \(fid) is not a member of \(group), so this Setting could never sign for it"
            case .masterAlreadySet(let master):
                return String(localized: "This FID's master is already \(master) on the chain. FEIP6 makes a master permanent, so another master carve would be paid for and ignored")
            case .homeUnchanged:
                return String(localized: "The chain already has this DOCK and DISK, so there is nothing to carve")
            case .underlying(let err):
                return "ActiveSession: \(err)"
            }
        }
    }

    public let configureSession: ConfigureSession
    public let mainFid: String
    public private(set) var setting: Setting
    public private(set) var liveFid: String

    public let storage: EncryptedKVStore
    /// Where this main's app-managed file copies live (downloads and
    /// materialized copies). Sits beside the per-main store, so file
    /// bytes inherit the same identity isolation the database has.
    public let dataDirectory: URL
    /// The FAPI client used by ``wallet`` and any other domain
    /// service that talks to a server. Mutable so the app shell can
    /// swap a stub for a real `FapiClient` after the user configures
    /// the FAPI server in Settings, without rebuilding the whole
    /// session.
    public private(set) var fapi: any FapiCalling

    private let settingUrl: URL

    init(
        configureSession: ConfigureSession,
        mainFid: String,
        setting: Setting,
        settingUrl: URL,
        storage: EncryptedKVStore,
        dataDirectory: URL,
        fapi: any FapiCalling
    ) {
        self.configureSession = configureSession
        self.mainFid = mainFid
        self.setting = setting
        self.liveFid = mainFid
        self.settingUrl = settingUrl
        self.storage = storage
        self.dataDirectory = dataDirectory
        self.fapi = fapi
    }

    // MARK: - identity views

    /// The KeyInfo for whatever FID the user is currently operating
    /// as (defaults to the main FID).
    public var liveKeyInfo: KeyInfo {
        // Setting.keyInfoMap is guaranteed to contain at least the
        // main entry (added at session-creation time). If liveFid is
        // ever set to something not in the map, switchLive(fid:)
        // refuses — so this force-unwrap is sound.
        setting.keyInfoMap[liveFid] ?? setting.keyInfoMap[mainFid]!
    }

    public var mainKeyInfo: KeyInfo { setting.keyInfoMap[mainFid]! }

    /// Whether the live FID can sign/decrypt. Watch-only entries
    /// return false; the UI should show "cold-sign export" affordances
    /// instead of the normal send button.
    public var canSign: Bool { liveKeyInfo.hasPrivkey && liveKeyInfo.kind.canSign }

    public func switchLive(fid: String) throws {
        guard setting.keyInfoMap[fid] != nil else {
            throw Failure.unknownLive(fid: fid)
        }
        liveFid = fid
    }

    // MARK: - prikey

    /// The 32-byte privkey for the **main** FID. Always available
    /// while the session is unlocked (the main always has a privkey).
    public func mainPrikey() throws -> Data {
        try configureSession.privkeyForMain(fid: mainFid)
    }

    /// The 32-byte privkey for the **live** FID. Throws for watch-only
    /// entries — callers handle that as the cold-sign path.
    public func livePrikey() throws -> Data {
        let info = liveKeyInfo
        guard info.hasPrivkey else { throw Failure.watchOnlyCannotSign(fid: info.fid) }
        do {
            let symkey = try configureSession.symkey()
            return try info.decryptPrikey(symkey: symkey)
        } catch let e as ConfigureSession.Failure {
            throw Failure.underlying(e)
        } catch {
            throw Failure.underlying(error)
        }
    }

    // MARK: - ssh

    /// The SSH identity for this vault: an ed25519 key derived one-way
    /// from ``mainPrikey()``.
    ///
    /// **Bound to the main FID, not the live one.** Switching to a
    /// watch-only sub-identity does not change which key opens your
    /// servers, so the Terminal pane stays open for every identity in
    /// the vault — see the note on ``SshEd25519Key`` for what that
    /// binding costs when the main FID changes.
    ///
    /// **A method, not a `lazy var`.** Caching it would keep the key
    /// alive for as long as anything held this session, which is
    /// exactly what vault lock is supposed to end. Deriving is one
    /// HKDF read, so there is nothing to save by caching.
    public func sshIdentity() throws -> SshEd25519Key {
        var priv = try mainPrikey()
        defer { priv.resetBytes(in: 0 ..< priv.count) }
        return try SshEd25519Key(mainPrikey: priv, mainFid: mainFid)
    }

    // MARK: - apk signing

    /// The Android app-signing identity for this vault: a P-256 key and
    /// a deterministic certificate, derived one-way from
    /// ``mainPrikey()``. Bound to the main FID and not cached, for the
    /// same reasons as ``sshIdentity()`` — see ``ApkSigningKey``.
    public func apkSigningKey() throws -> ApkSigningKey {
        var priv = try mainPrikey()
        defer { priv.resetBytes(in: 0 ..< priv.count) }
        return try ApkSigningKey(mainPrikey: priv, mainFid: mainFid)
    }

    // MARK: - sub-identities

    /// Add a watch-only sub-identity (just an FID we want to track,
    /// no privkey). Phase 5.7 handles `.watched`; the other kinds
    /// (multisig / servant) follow the same shape but need their own
    /// signing UI and are deferred.
    @discardableResult
    public func addWatchedFid(
        _ fid: String,
        label: String = "",
        pubkey: Data? = nil,
        master: String? = nil
    ) throws -> KeyInfo {
        let info = KeyInfo(
            fid: fid,
            pubkey: pubkey,
            prikeyCipher: nil,
            label: label,
            kind: .watched,
            master: master
        )
        try addSubIdentity(info)
        return info
    }

    /// Register a **multisig group** this FID is a member of.
    ///
    /// Local, like every other sub-identity: a multisig address is
    /// derived from its members' public keys, so it needs no carve to
    /// come into being and no permission to record. What this stores
    /// that the other kinds do not is the group itself — members,
    /// order and m-of-n — because without the redeem script a 3…
    /// address is unspendable.
    ///
    /// Refuses a group the main FID does not belong to. Registering
    /// one would list an identity that can never be lived as, and the
    /// failure would only surface later, at signing time, as "not a
    /// member".
    @discardableResult
    public func addMultisigFid(
        _ multisig: Multisig,
        label: String = ""
    ) throws -> KeyInfo {
        guard let fid = multisig.id, !fid.isEmpty else {
            throw Failure.multisigIncomplete
        }
        guard multisig.contains(mainFid) else {
            throw Failure.notAMultisigMember(fid: mainFid, group: fid)
        }
        let info = KeyInfo(
            fid: fid,
            pubkey: nil,
            prikeyCipher: nil,
            label: label,
            kind: .multisig,
            multisig: multisig
        )
        try addSubIdentity(info)
        return info
    }

    /// The registered group behind a multisig FID, or nil if that FID
    /// is not a multisig entry of this Setting.
    public func multisigGroup(for fid: String) -> Multisig? {
        guard let info = setting.keyInfoMap[fid], info.kind == .multisig else { return nil }
        return info.multisig
    }

    /// Register a **servant** — a FID that has named this one as its
    /// master on chain.
    ///
    /// Purely local, and deliberately so: the relationship was created
    /// by the servant's own carve (see
    /// ``DirectoryService/myServants(of:after:size:timeoutMs:)``), so
    /// there is nothing for the master to publish. This only records
    /// which of them we want listed in the person menu.
    ///
    /// The entry carries no privkey *cipher*, so ``canSign`` is false
    /// for it until the servant's key is actually imported — even
    /// though ``KeyKind/canSign`` is true for the kind. That is the
    /// right way round: the kind says "a servant may act", the missing
    /// cipher says "we do not hold this one's key yet".
    @discardableResult
    public func addServantFid(
        _ fid: String,
        label: String = "",
        pubkey: Data? = nil
    ) throws -> KeyInfo {
        let info = KeyInfo(
            fid: fid,
            pubkey: pubkey,
            prikeyCipher: nil,
            label: label,
            kind: .servant,
            master: mainFid
        )
        try addSubIdentity(info)
        return info
    }

    /// Register any non-main ``KeyInfo`` (watched / multisig /
    /// servant — e.g. a master record fetched from the directory) in
    /// this Setting and persist. Refuses to overwrite the main entry.
    public func addSubIdentity(_ info: KeyInfo) throws {
        guard info.fid != mainFid else {
            throw Failure.cannotReplaceMain(fid: info.fid)
        }
        setting.keyInfoMap[info.fid] = info
        try saveSetting()
    }

    /// Rename a registered key. Whitespace-only input clears the label
    /// rather than storing a blank-looking one, so the FID bar falls
    /// back to its "add a label" affordance instead of showing an
    /// invisible name.
    ///
    /// For the main FID the label lives in two places — this Setting's
    /// `keyInfoMap` and the parent Configure's `mainCidInfoMap`, which
    /// is what the identity chooser reads before any Setting is
    /// decrypted — so both are written.
    public func setLabel(_ label: String, forFid fid: String) throws {
        let trimmed = label.trimmingCharacters(in: .whitespacesAndNewlines)
        guard var info = setting.keyInfoMap[fid] else {
            throw Failure.unknownLive(fid: fid)
        }
        if info.label != trimmed {
            info.label = trimmed
            setting.keyInfoMap[fid] = info
            try saveSetting()
        }
        if fid == mainFid {
            do {
                try configureSession.setMainLabel(trimmed, fid: fid)
            } catch {
                throw Failure.underlying(error)
            }
        }
    }

    @discardableResult
    public func removeSubIdentity(fid: String) throws -> Bool {
        guard fid != mainFid else { return false }   // never remove the main
        guard setting.keyInfoMap.removeValue(forKey: fid) != nil else {
            return false
        }
        if liveFid == fid { liveFid = mainFid }
        try saveSetting()
        return true
    }

    // MARK: - prikey backup

    /// Whether this main FID's private key has been copied somewhere outside this
    /// Mac. Drives the getting-started checklist; see ``Setting/prikeyBackedUp``.
    public var prikeyBackedUp: Bool { setting.prikeyBackedUp }

    /// Record that the user has taken their copy. Android flips the same flag when
    /// its backup dialog reports Done, and treats *Later* as leaving it unset so the
    /// prompt comes back — the flag says "was offered and taken", never "was shown".
    public func markPrikeyBackedUp() throws {
        guard !setting.prikeyBackedUp else { return }
        setting.prikeyBackedUp = true
        try saveSetting()
    }

    // MARK: - getting started

    public var onboardingSkipped: Set<OnboardingStep> { setting.onboardingSkipped }
    public var onboardingStarted: Bool { setting.onboardingStarted }
    public var onboardingCompleted: Bool { setting.onboardingCompleted }
    public var onboardingHidden: Bool { setting.onboardingHidden }

    /// Leave a skippable step undone for good. Required steps cannot be
    /// skipped; asking to is a no-op rather than an error, since the only
    /// caller is a button that is not drawn for them.
    public func skipOnboardingStep(_ step: OnboardingStep) throws {
        guard step.isSkippable, !setting.onboardingSkipped.contains(step) else { return }
        setting.onboardingSkipped.insert(step)
        try saveSetting()
    }

    public func markOnboardingStarted() throws {
        guard !setting.onboardingStarted else { return }
        setting.onboardingStarted = true
        try saveSetting()
    }

    public func markOnboardingCompleted() throws {
        guard !setting.onboardingCompleted else { return }
        setting.onboardingCompleted = true
        try saveSetting()
    }

    public func setOnboardingHidden(_ hidden: Bool) throws {
        guard setting.onboardingHidden != hidden else { return }
        setting.onboardingHidden = hidden
        try saveSetting()
    }

    // MARK: - persistence

    /// Re-encrypt and write the Setting body file. Called automatically
    /// after any mutation; exposed for callers who batch changes.
    public func saveSetting() throws {
        let symkey: Data
        do {
            symkey = try configureSession.symkey()
        } catch {
            throw Failure.underlying(error)
        }
        do {
            // Same binding the load used, or every save would drop the
            // file back to authenticating under its filename alone.
            try EncryptedFile.write(
                setting, to: settingUrl, key: symkey,
                aad: ConfigureSession.settingAad(fid: mainFid)
            )
        } catch {
            throw Failure.underlying(error)
        }
    }

    // MARK: - lazy domain services

    public lazy var preferences: PreferencesStore = PreferencesStore(kv: storage)
    /// Saved SSH destinations. See ``SshServersStore`` for why the
    /// rows being encrypted matters more here than elsewhere.
    public lazy var sshServers: SshServersStore = SshServersStore(kv: storage)
    public lazy var contacts: ContactsStore = ContactsStore(kv: storage)
    public lazy var secrets: SecretsStore  = SecretsStore(kv: storage)
    public lazy var proofs: ProofsStore    = ProofsStore(kv: storage)
    /// Protocol drafts, the cached registry window and the hidden list —
    /// the first of the four Construct records. See ``ProtocolsStore``
    /// for why drafts and cache live in separate namespaces.
    public lazy var protocols: ProtocolsStore = ProtocolsStore(kv: storage)
    /// Code drafts, the cached registry window and the hidden list —
    /// the second of the four Construct records. Same shape as
    /// ``ProtocolsStore``, over the `code` index.
    public lazy var codes: CodesStore = CodesStore(kv: storage)

    /// Service drafts, the cached registry window and the hidden list —
    /// the third of the four Construct records. Same shape as
    /// ``CodesStore``, over the `service` index.
    ///
    /// **Not ``homeServices``.** That resolver caches SID→URL answers
    /// for the message path; this caches registry rows for the pane.
    /// Same index, different jobs — see ``ServicesStore``.
    public lazy var services: ServicesStore = ServicesStore(kv: storage)

    /// App drafts, the cached registry window and the hidden list — the
    /// last of the four Construct records. Same shape as ``CodesStore``,
    /// over the `app` index.
    public lazy var apps: AppsStore = AppsStore(kv: storage)
    /// Cached token ledgers, holdings, history and the two hidden
    /// lists. See ``TokensStore`` — everything in it is a cache except
    /// what the user chose to hide.
    /// Published text works — cached chain rows and local drafts. The
    /// first of the Publish family (Phase 8.8); see ``TextsStore``.
    public lazy var texts: TextsStore      = TextsStore(kv: storage)
    /// Annotations on published works, cached and drafted the same way.
    /// Keyed by remark id; the thread under a work is ``RemarksStore/all(on:)``.
    public lazy var remarks: RemarksStore  = RemarksStore(kv: storage)
    /// Formal statements — carved in full, and never touched again.
    /// The one Publish store with no update path; see ``StatementsStore``.
    public lazy var statements: StatementsStore = StatementsStore(kv: storage)

    /// Published images, sounds and videos — one store per kind, over
    /// the `image` / `sound` / `video` indices. Cheap to build (a
    /// namespace over ``storage``), so this is a function rather than
    /// three lazy properties.
    public func media(_ kind: MediaKind) -> MediaStore {
        MediaStore(kv: storage, kind: kind)
    }
    /// Records by contacts followed for their kind (``Contact/isFollowed(_:)``),
    /// and how far each index has been read. See ``FollowingSync``.
    public lazy var following: FollowingStore = FollowingStore(kv: storage)
    /// App, service, protocol and code records by followed contacts.
    /// See ``ConstructFollowingSync``.
    public lazy var constructFollowing: ConstructFollowingStore = ConstructFollowingStore(kv: storage)

    /// The user's favorites, one ordered list per kind. Local only; see
    /// FAVORITES_SPEC.md and ``FavoritesStore``.
    public lazy var favorites: FavoritesStore = FavoritesStore(kv: storage)

    /// Re-reads favorites from the chain.
    public var favoritesService: FavoritesService { FavoritesService(fapi: fapi) }

    /// A pass over every followed contact's new records — at login, and
    /// from a Following tab's Refresh.
    public var followingSync: FollowingSync {
        FollowingSync(publish: publish, store: following, contacts: contacts)
    }
    public lazy var tokens: TokensStore    = TokensStore(kv: storage)
    public lazy var mails: MailsStore      = MailsStore(kv: storage)
    public lazy var hats: HatsStore        = HatsStore(kv: storage)
    /// The cached on-chain activity window and its seen-watermark.
    /// The feed is public and identity-independent; what counts as
    /// *new* is not, which is why it lives on this identity's DB.
    public lazy var newsCache: NewsStore   = NewsStore(kv: storage)
    /// Chat threads (the index) and their transcripts (one namespace
    /// each) — see ``MessagesStore`` for why those are separate.
    public lazy var conversations: ConversationsStore = ConversationsStore(kv: storage)
    public lazy var messages: MessagesStore = MessagesStore(kv: storage)
    /// Versioned team/room keys. P2P is not in here — it seals
    /// AsyTwoWay and stores nothing.
    public lazy var symkeys: SymkeyStore = SymkeyStore(kv: storage)
    /// The key requests this device has outstanding. Read by the router
    /// to tell an answer from an unsolicited push (FIMP §4.2), by the
    /// courier to pace re-asking (§7.4), and by the chat UI to show that
    /// a recovery is waiting on somebody.
    public lazy var keyAsks: KeyAsksStore = KeyAsksStore(kv: storage)
    /// Every symkey this device gave away or took in — FIMP §9.7. Local,
    /// durable, and never transmitted.
    public lazy var keyLedger: KeyLedger = KeyLedger(kv: storage)
    /// The durable outbox, and what we last observed about each peer.
    public lazy var outbox: MessageQueue = MessageQueue(kv: storage)
    public lazy var peers: PeerBook = PeerBook(kv: storage)
    public lazy var rooms: RoomsStore = RoomsStore(kv: storage)
    /// The two on-chain group flavours. Caches of what `base.search`
    /// says — unlike ``rooms``, losing them costs only a sync.
    public lazy var teams: TeamsStore = TeamsStore(kv: storage)
    public lazy var squares: SquaresStore = SquaresStore(kv: storage)

    /// On-chain group sync. Computed so a ``setFapi(_:)`` swap is
    /// picked up.
    public var groups: GroupService { GroupService(fapi: fapi) }

    /// What ``groups`` is for a team, for a room: the thing that carries
    /// a room record across into the row the chat list draws. A room has
    /// no chain to sync from, so every place that changes a room has to
    /// call this — there is no later pass that would notice.
    public var roomConversations: RoomConversations {
        RoomConversations(rooms: rooms, symkeys: symkeys, conversations: conversations)
    }

    /// Who each group row's avatar badges. A repair pass rather than a
    /// sync — it reads only local stores — so it is cheap enough to run
    /// whenever the chat list is drawn.
    public var groupOwners: GroupOwners {
        GroupOwners(rooms: rooms, teams: teams, squares: squares, conversations: conversations)
    }

    /// Turns the `home` map of a FID, team, square or room into URLs —
    /// what every delivery route needs before it can go anywhere.
    /// Lazy, so its SID→URL cache survives across sends.
    public lazy var homeServices: HomeServiceResolver = HomeServiceResolver(fapi: fapi)

    /// Sharing a file in a chat, over the Phase 8.4 two-HAT flow.
    public var fileShare: FileShareService {
        FileShareService(files: files, hats: hats, sync: hatSync)
    }

    /// Store-and-forward against our own DOCK — whatever server ``fapi``
    /// is pointed at. A put aimed at *someone else's* DOCK goes through
    /// this one's forwarding, which is what `targetDockUrl` is for.
    public var dockService: DockService { DockService(fapi: fapi) }

    /// Reads over the `text` and `remark` indices. Computed so a
    /// ``setFapi(_:)`` swap is picked up.
    public var publish: PublishService { PublishService(fapi: fapi) }

    /// The bytes behind a published work's `did` — store on publish,
    /// fetch on read. See ``PublishBody``.
    ///
    /// **The third read attempt is wired here and nowhere else.** A
    /// body we do not hold and our own DISK does not have is asked of
    /// the *publisher's* DISK, which means resolving their home map and
    /// opening a connection to a server we do not otherwise talk to.
    /// The client cache that can do that is ``dockRegistry`` — it is
    /// named for the first thing that needed it, but what it holds is
    /// one FAPI client per server, which is exactly what a foreign DISK
    /// needs too. Opening a second cache beside it would mean two
    /// sockets to the same host whenever a publisher's DOCK and DISK
    /// are the same machine, which is the normal case.
    public var publishBody: PublishBody {
        let directory = self.directory
        let resolver = self.homeServices
        let registry = self.dockRegistry
        return PublishBody(
            files: files, hats: hats, sync: hatSync, disk: disk,
            foreignDisk: { publisherFid in
                guard let freer = try? await directory.freerByIds([publisherFid])[publisherFid],
                      let url = await resolver.resolve(home: freer.home, key: ServiceName.disk),
                      let client = await registry.client(for: url)
                else { return nil }
                return DiskService(fapi: client)
            },
            // A record's `locas` entry is a home value in all but name:
            // `(sid)<SID>` or `fudp://host:port`, which the resolver
            // already turns into an address. PublishBody hands over only
            // those two forms; `https://` entries never reach here.
            locaDisk: { loca in
                guard let url = await resolver.resolve(loca),
                      let client = await registry.client(for: url)
                else { return nil }
                return DiskService(fapi: client)
            }
        )
    }

    /// `locas` as a carve should state them: each `fudp://` DISK
    /// address replaced by `(sid)<SID>` of the DISK service running
    /// there, when that can be learned.
    ///
    /// **Why a SID and not the address.** An upload is tagged with
    /// whatever ``HatSyncService/currentLocation`` knows, and with no
    /// DISK provider pinned that is the FAPI server's address. That is
    /// fine in a HAT on this Mac, but a carve is permanent: a server
    /// that moves host or port leaves an address dead forever, while a
    /// SID is re-resolved to wherever the service's record points now.
    /// An address whose SID cannot be found is kept as it is — still a
    /// valid FEIP21 location, only a less durable one.
    public func carveFormLocas(_ locas: [String]?) async -> [String]? {
        guard let locas, !locas.isEmpty else { return locas }
        var out: [String] = []
        for loca in locas {
            var entry = loca
            if loca.hasPrefix(Hat.fudpLocationPrefix), let sid = await diskSid(at: loca) {
                entry = Hat.sidLocationPrefix + sid
            }
            if !out.contains(entry) { out.append(entry) }
        }
        return out
    }

    /// The SID of our BASE server when it offers DOCK, or nil: what a new
    /// Room's DOCK is filled in with, as on Android.
    public func baseDockSid() async -> String? {
        let set = (try? preferences.load().preferredFapiService).flatMap { $0.isEmpty ? nil : $0 }
        let registered = await dockRegistry.ownDockUrl
        guard let url = set ?? registered else { return nil }
        return await sid(offering: ServiceName.dock, at: url)
    }

    /// The SID of the DISK service at `url`, or nil.
    func diskSid(at rawUrl: String) async -> String? {
        await sid(offering: ServiceName.disk, at: rawUrl)
    }

    /// The SID of the service at `url` that offers `component`, or nil.
    ///
    /// The server is asked first, through its PONG advert — free, and
    /// answered below the billing gate, the same route
    /// ``dockTopUp(for:timeoutMs:)`` takes. Then the resolver's cache,
    /// then a chain search for such a record naming this address.
    private func sid(offering component: String, at rawUrl: String) async -> String? {
        let url = FudpUrl.normalize(rawUrl) ?? rawUrl
        let ownUrl = try? preferences.load().preferredFapiService
        let client: (any FapiCalling)? = FudpUrl.sameEndpoint(ownUrl, url)
            ? fapi
            : await dockRegistry.client(for: url)
        if let asker = client as? PongInfoAsking,
           let info = try? await asker.pongInfo(timeoutMs: 5_000),
           let hit = DockTopUp.services(fromPongInfo: info)
               .first(where: { $0.offers(component) && !$0.sid.isEmpty }) {
            return hit.sid
        }
        if let cached = await homeServices.cachedService(url: url),
           cached.offers(component), !cached.sid.isEmpty {
            return cached.sid
        }
        if let found = try? await directory.service(
            at: url, offering: [component], timeoutMs: 10_000
        ), !found.sid.isEmpty {
            return found.sid
        }
        return nil
    }

    /// Which DOCK each conversation lives on, and a connected client per
    /// server. Lazy and long-lived: it caches one connection per DOCK,
    /// and rebuilding it per send would open a new socket for every
    /// message. The app shell configures it (see
    /// ``DockRegistry/configure(ownDockUrl:ownClient:connect:)``)
    /// whenever the FAPI settings change.
    public lazy var dockRegistry: DockRegistry = DockRegistry(
        resolver: homeServices, kv: storage
    )

    /// Re-derive which DOCK each group we belong to lives on.
    ///
    /// Call after a group sync, after joining or leaving one, and at
    /// startup: the registry is what a collect polls, so a group missing
    /// from it is a conversation that silently receives nothing.
    ///
    /// **Keyed on the main FID, not the live one — deliberately.** Your
    /// mailbox does not follow an identity switch. The transport under
    /// this registry is a FUDP connection handshaked with
    /// ``mainPrikey()`` (the app shell has no other key to offer), so
    /// `ownDockUrl` is the *main's* server whoever you are living as.
    /// Passing `liveFid` here therefore did two wrong things at once
    /// while a sub-identity was live: it asked the main's DOCK for items
    /// addressed to a FID that server holds nothing for, and — because
    /// the group queries below are membership tests — it found no teams,
    /// squares or rooms and rebuilt the map with **every group entry
    /// dropped**, so group messages stopped arriving until something
    /// refreshed it again from the main.
    ///
    /// Pinning to `mainFid` also keeps the cursor rows
    /// (``DockRegistry/cursorNamespace``) on one key instead of
    /// churning a fresh set per identity.
    public func refreshDockRegistry() async {
        await dockRegistry.refresh(ownFid: mainFid, ownHome: mainHome, groups: dockGroups())
    }

    /// ``refreshDockRegistry()`` if a group was joined, left or moved since.
    /// Returns whether it was, so the caller can collect at once. For after
    /// anything that may have changed one without a screen of its own, such as
    /// a Room's details arriving.
    @discardableResult
    public func refreshDockRegistryIfStale() async -> Bool {
        guard await !dockRegistry.isBuilt(from: dockGroups(), ownHome: mainHome) else { return false }
        await refreshDockRegistry()
        return true
    }

    private func dockGroups() -> [DockRegistry.GroupRef] {
        var groups: [DockRegistry.GroupRef] = []
        for team in (try? teams.joined(by: mainFid)) ?? [] {
            guard let id = team.id else { continue }
            groups.append(.init(id: id, type: .team, home: team.home))
        }
        for square in (try? squares.joined(by: mainFid)) ?? [] {
            guard let id = square.id else { continue }
            groups.append(.init(id: id, type: .square, home: square.home))
        }
        for room in (try? rooms.active()) ?? [] {
            guard let id = room.id, room.isMember(mainFid) else { continue }
            groups.append(.init(id: id, type: .room, home: room.home))
            // A key or member list may have come by a way that told nobody.
            retryHeldGames(inRoom: id)
        }
        // A square join still waiting for the chain is read already: its
        // thread is open, and its DOCK serves anyone who asks.
        let now = Date()
        for fid in Set([mainFid, liveFid]) {
            for pending in (try? pendingGroups.all(fid: fid, type: .square)) ?? []
            where pending.act == .join && !pending.isOverdue(now: now) {
                guard !groups.contains(where: { $0.type == .square && $0.id == pending.groupId }) else { continue }
                groups.append(.init(id: pending.groupId, type: .square, home: pending.home))
            }
        }
        return groups
    }

    /// The main FID's `home` as the chain last gave it.
    private var mainHome: [String: String]? {
        (try? liveFidInfoCache.get(fid: mainFid))?.home ?? (try? knownHome(of: mainFid)) ?? nil
    }

    /// Read our messages where our `home` now says they are put. Returns
    /// whether that has changed, so the caller can collect at once.
    public func followHomeDock() async -> Bool {
        guard let home = mainHome, await dockRegistry.ownHomeDock != home[ServiceName.dock] else { return false }
        await refreshDockRegistry()
        return true
    }

    /// The loop that moves messages: drains the outbox onto a DOCK and
    /// collects what one is holding for us.
    public var courier: MessageCourier {
        let teams = self.teams
        let squares = self.squares
        let rooms = self.rooms
        // The keys this device can seal with right now: the live identity's
        // and the main's. Read once per courier, which is built per use.
        var heldKeys: [String: Data] = [:]
        if let key = try? mainPrikey() { heldKeys[mainFid] = key }
        if let key = try? livePrikey() { heldKeys[liveFid] = key }
        let prikeys = heldKeys
        return MessageCourier(
            outbox: outbox,
            messages: messages,
            chat: chat,
            peers: peers,
            dock: dockService,
            resolver: homeServices,
            directory: DirectoryService(fapi: fapi),
            registry: dockRegistry,
            groupHome: { targetId in
                if let team = try? teams.get(id: targetId)?.home { return team }
                if let square = try? squares.get(id: targetId)?.home { return square }
                return try? rooms.get(id: targetId)?.home
            },
            routeSignal: callAwareRoute,
            squareSender: { [squareRoster, groups] sender, squareId, storedAt in
                await squareRoster.check(sender: sender, squareId: squareId, storedAt: storedAt) { id in
                    var square = try await groups.fetchByIds(
                        Square.self, entity: "square", ids: [id], timeoutMs: 10_000
                    )[id]
                    if square?.id == nil || square?.id?.isEmpty == true { square?.id = id }
                    return square
                }
            },
            prikeyFor: { fid in prikeys[fid] },
            seen: seenMessages,
            keyAsks: keyAsks,
            learnSigner: { [keys] fid, pubkey in
                // Written only when new or changed, so a busy DOCK does
                // not rewrite the same row on every message. `upsert`
                // re-derives the FID, so a mismatch cannot be stored.
                guard (try? keys.pubkey(forFid: fid)) != pubkey else { return }
                try? keys.upsert(PubkeyRecord(fid: fid, pubkey: pubkey))
            },
            refreshMembership: { [groups, teams, conversations, consensusSignatures, keyRotations, symkeys, membershipRecheck, liveFid] _ in
                // The same incremental sync the Teams tab runs, not a
                // fetch of the one team: storing one team at a newer
                // height would step the sync's watermark over changes
                // to the others (see `GroupService.fetchTeamOffers`).
                // A member added since the last sync moved the team's
                // height, so incremental is enough to see them.
                guard membershipRecheck.claim(now: Date()) else { return false }
                let result = try? await groups.syncTeams(
                    fid: liveFid, into: teams, conversations: conversations,
                    signatures: consensusSignatures,
                    rotations: keyRotations, symkeys: symkeys, timeoutMs: 10_000
                )
                return (result?.merged ?? 0) > 0
            },
            games: gameHooks
        )
    }

    /// Every chat's games on this device (GAME_SPEC). Long-lived: it knows
    /// what of ours is on its way.
    public lazy var gameBoard = GameBoard(kv: storage)

    /// Rooms' game messages that wait for a key or a member list.
    public lazy var heldGames = HeldGames(kv: storage)

    /// Who is in a square, for keeping only members' messages. Long-lived,
    /// unlike the courier, so a square read from the chain is remembered
    /// between collects.
    public lazy var squareRoster: SquareRoster = {
        let squares = self.squares
        return SquareRoster(local: { id in try? squares.get(id: id) })
    }()

    /// Room notifications, key shares and key requests.
    ///
    /// Built here and handed to the courier as a closure, because the
    /// router needs this identity's private key and four stores, and the
    /// courier should keep knowing about none of them.
    ///
    /// **Nil when the session cannot sign.** Every branch of the router
    /// either opens a key sealed to us or seals one to somebody else,
    /// and a watch-only session can do neither; a router without a key
    /// would answer "no" to everything, which is harder to read than not
    /// being there.
    /// Calls and meetings (VOICE_SPEC §3): `CALL` messages go to ``callInbox``;
    /// everything else to the room and key router.
    public let callInbox = CallInbox()

    private var callAwareRoute: (@Sendable (ImMessage, String, Date) throws -> SignalRouter.Outcome)? {
        let route = signalRoute
        let inbox = callInbox
        return { message, liveFid, now in
            if message.contentType == .call {
                inbox.deliver(message, liveFid: liveFid)
                return SignalRouter.Outcome(note: "call")
            }
            return try route?(message, liveFid, now) ?? SignalRouter.Outcome()
        }
    }

    /// A 1:1 `CALL` message, out at once rather than at the next drain: a
    /// ring is meant to arrive now (§6.3). It is a signal, so no chat row.
    public func sendCallSignal(to fid: String, json: String, now: Date = Date()) throws {
        var m = ImMessage.make(type: .p2p, from: liveFid, to: fid, contentType: .call, now: now).named()
        m.content = json
        m.unread = false
        try outbox.enqueue(m, in: Conversation.id(type: .p2p, targetId: fid), now: now)
        let courier = self.courier
        let from = liveFid
        Task { _ = try? await courier.drainOutbox(as: from) }
    }

    /**
     * A local entry in the chat with `peerFid`: "Call, 4:12", "Missed call",
     * "Declined" (§10). Built from the signalling, never sent; its content is
     * the record JSON Android writes, so both show it the same way.
     */
    public func recordCall(peerFid: String, _ record: CallSignaller.CallRecord) throws {
        var m = record.outgoing
            ? ImMessage.make(type: .p2p, from: liveFid, to: peerFid, contentType: .call).named()
            : ImMessage.make(type: .p2p, from: peerFid, to: liveFid, contentType: .call).named()
        m.content = record.json
        m.timestamp = record.atMs
        m.status = record.outgoing ? .sent : .delivered
        m.unread = !record.outgoing && record.kind == .MISSED
        try messages.put(m, in: Conversation.id(type: .p2p, targetId: peerFid))
        try conversations.record(m, myFid: liveFid)
    }

    private var signalRoute: (@Sendable (ImMessage, String, Date) throws -> SignalRouter.Outcome)? {
        guard let privkey = try? livePrikey(), let service = try? roomService else { return nil }
        // The FID `privkey` belongs to, captured with it. The router is
        // handed a live FID per message, and the two must agree before
        // a derived pubkey may stand in for an address-book lookup.
        let ownFid = self.liveFid
        let rooms = self.rooms
        let teams = self.teams
        let symkeys = self.symkeys
        let invites = self.roomInvites
        let contacts = self.contacts
        let keys = self.keys
        let roomConversations = self.roomConversations
        let historyShares = self.historyShares
        let squares = self.squares
        let teamOffers = self.teamOffers
        let keyAsks = self.keyAsks
        let keyLedger = self.keyLedger
        return { message, liveFid, now in
            let router = SignalRouter(
                rooms: rooms,
                teams: teams,
                symkeys: symkeys,
                invites: invites,
                roomService: service,
                roomConversations: roomConversations,
                privkey: privkey,
                pubkeys: { fid in
                    // **Our own FID first, from our own key.** The
                    // address book is for other people: it is filled
                    // from contact carves, and nobody carves a contact
                    // for themselves — so a lookup of our own FID
                    // answers nil, and a key request from our *other
                    // device* (which arrives as a request from us, to
                    // us) would be dropped for having no pubkey to seal
                    // to. Deriving it costs one curve multiplication and
                    // cannot be stale, which a cached row could be.
                    if fid == liveFid, fid == ownFid {
                        return try? Secp256k1.publicKey(fromPrivateKey: privkey)
                    }
                    // Then the address book, then whatever a verified
                    // envelope from them taught us. A team member need
                    // not be a contact, and a key request from one used
                    // to be dropped as "no pubkey" though the request
                    // itself carried the pubkey, signed.
                    if let known = try contacts.get(fid: fid)?.pubkey { return known }
                    return try keys.pubkey(forFid: fid)
                },
                historyShares: historyShares,
                squares: squares,
                teamOffers: teamOffers,
                keyAsks: keyAsks,
                keyLedger: keyLedger
            )
            return try router.route(message, as: liveFid, now: now)
        }
    }

    /// Room invitations waiting for an answer.
    public lazy var roomInvites: RoomInvitesStore = RoomInvitesStore(kv: storage)

    /// Teams inviting this identity in, or handing themselves to it —
    /// from the chain, and from the notices that announce them.
    public lazy var teamOffers: TeamOffersStore = TeamOffersStore(kv: storage)

    /// Teams and squares carved for and not yet shown by the chain.
    public lazy var pendingGroups: PendingGroupsStore = PendingGroupsStore(kv: storage)
    /// Messages already taken in, so a replayed envelope is not acted on twice.
    public lazy var seenMessages: SeenMessagesStore = SeenMessagesStore(kv: storage)
    public lazy var pendingIdentityCarves: PendingIdentityCarvesStore = PendingIdentityCarvesStore(kv: storage)

    /// Record a broadcast create, join or take-over, so the list can say
    /// it is waiting for the chain. Never throws: a row that could not
    /// be written costs a reassurance, not the carve.
    public func notePendingGroup(
        _ type: ImType, id: String, name: String?, act: PendingGroup.Act,
        txid: String, home: [String: String]? = nil, now: Date = Date()
    ) {
        try? pendingGroups.record(PendingGroup(
            fid: liveFid, type: type, groupId: id, name: name, act: act, txid: txid,
            broadcastAt: Int64(now.timeIntervalSince1970 * 1000), home: home
        ))
    }

    /// The square join this identity broadcast for `squareId` and the
    /// chain does not show yet, if any.
    public func pendingSquareJoin(_ squareId: String) -> PendingGroup? {
        ((try? pendingGroups.all(fid: liveFid, type: .square)) ?? [])
            .last { $0.groupId == squareId && $0.act == .join }
    }

    /// Open the thread of a square whose join was just broadcast, so it can
    /// be read while the join waits for a block. Returns the conversation id.
    ///
    /// The square goes into the conversation list only — not the squares
    /// store, which holds squares we are in and whose highest height the
    /// next membership sync starts from.
    @discardableResult
    public func openJoiningSquare(_ square: Square) throws -> String? {
        try groups.openJoining(square, conversations: conversations)
    }

    /// Things in a chat flavour that wait on this identity's answer and
    /// are not unread messages — room invitations; team invitations,
    /// transfers and consensus agreements. What a tab badge and the
    /// Overview count beside unread, so an invitation that arrives while
    /// the user is elsewhere is not only visible from inside its tab.
    public func awaitingAnswer(type: ImType, now: Date = Date()) -> Int {
        switch type {
        case .room:
            return (try? roomInvites.all().count) ?? 0
        case .team:
            let offers = (try? teamOffers.waiting(fid: liveFid, now: now).count) ?? 0
            let agreements = (try? consensusSignatures.outstanding().count) ?? 0
            let rotations = (try? keyRotations.outstanding().count) ?? 0
            return offers + agreements + rotations
        case .p2p, .square:
            return 0
        }
    }

    /// History asks we sent, asks waiting for a person here, and answers
    /// waiting to be fetched. See ``HistoryShare``.
    public lazy var historyShares: HistorySharesStore = HistorySharesStore(kv: storage)

    /// Asking for, handing over and filing a conversation's messages.
    /// Computed so a ``setFapi(_:)`` swap reaches the DISK it uploads to.
    ///
    /// The export directory sits inside ``dataDirectory`` on purpose:
    /// ``FileVault`` deletes app-managed copies only there, which is what
    /// lets the approval remove its plaintext export with the record.
    public var historyShare: HistoryShareService {
        HistoryShareService(
            messages: messages, conversations: conversations,
            symkeys: symkeys, outbox: outbox, shares: historyShares,
            files: files, hats: hats, sync: hatSync,
            exportDirectory: dataDirectory.appendingPathComponent("history-exports", isDirectory: true)
        )
    }

    /// Everything a DOCK fetch should ask for: this identity, plus every
    /// group it belongs to — a team's messages are addressed to the
    /// team, so asking only for our FID would collect none of them.
    public func dockRecipientIds() throws -> [String] {
        var ids = [liveFid]
        ids += try teams.joined(by: liveFid).compactMap(\.id)
        ids += try squares.joined(by: liveFid).compactMap(\.id)
        ids += try rooms.active().filter { $0.isMember(liveFid) }.compactMap(\.id)
        return ids
    }

    /// The send/receive path the chat pane and the transport share.
    ///
    /// The stranger gate is wired in here rather than at the call sites,
    /// so there is no way to receive a message on a path that skips it.
    public var chat: ChatService {
        let contacts = self.contacts
        return ChatService(
            messages: messages, conversations: conversations,
            symkeys: symkeys, outbox: outbox,
            policy: contactPolicy, requests: messageRequests,
            isContact: { fid in ((try? contacts.get(fid: fid)) ?? nil) != nil }
        )
    }

    /// What an incoming call from `sender` may do (VOICE_SPEC §3.2): the
    /// chat's stranger gate, applied to calls.
    public enum CallGate: Equatable, Sendable {
        /// Ring. An accepted contact is remembered, as a message would be.
        case ring
        /// A stranger not yet accepted: no ring, only a missed call to see.
        case missed
        /// Blocked.
        case drop
    }

    public func callGate(sender: String) -> CallGate {
        guard sender != liveFid, let policy = try? contactPolicy.load(liveFid: liveFid) else { return .drop }
        let isContact = ((try? contacts.get(fid: sender)) ?? nil) != nil
        switch policy.decide(sender: sender, isContact: isContact) {
        case .deliver: return .ring
        case .acceptAndDeliver:
            _ = try? contactPolicy.mutate(liveFid: liveFid) { $0.allow(sender) }
            return .ring
        case .hold: return .missed
        case .drop: return .drop
        }
    }

    /// Who may start a conversation with this identity.
    public lazy var contactPolicy: ContactPolicyStore = ContactPolicyStore(kv: storage)
    private lazy var requestsStore: MessageRequestsStore = MessageRequestsStore(kv: storage)

    /// Messages held from senders this identity has not agreed to hear
    /// from.
    public var messageRequests: MessageRequests {
        MessageRequests(
            requests: requestsStore, messages: messages, conversations: conversations
        )
    }

    /// The public first-FCH request board — the one place a FID with no
    /// coins can still be heard, and the list of people waiting for one.
    ///
    /// Built on ``dockRegistry`` like every other foreign server: the
    /// board lives on somebody else's DOCK, and opening a second client
    /// cache beside the registry would mean two sockets to a host we may
    /// already be talking to.
    public var firstFchBoard: FirstFchBoard {
        FirstFchBoard(
            directory: directory, resolver: homeServices, registry: dockRegistry,
            state: firstFchBoardState, liveFid: liveFid
        )
    }

    /// What each identity has done with the board: how far it has read,
    /// whether it has asked, and whether it looks at login.
    public lazy var firstFchBoardState: FirstFchBoardStore = FirstFchBoardStore(kv: storage)

    /// Everything ``ChatGate`` needs to answer whether this identity may
    /// send into this conversation.
    ///
    /// Gathering the facts is this session's job because it owns the
    /// four stores they come from; deciding on them is ``ChatGate``'s,
    /// so the rule stays testable without any of this.
    ///
    /// A conversation whose backing record is *missing* reads as "not a
    /// member", which is the safe reading: a team we have never synced
    /// and a team we were thrown out of look identical from here, and of
    /// the two possible mistakes, refusing to send is the recoverable
    /// one.
    public func chatGateFacts(for conversation: Conversation) -> ChatGate.Facts {
        var facts = ChatGate.Facts(type: conversation.type, canSign: canSign)
        facts.leftGroup = conversation.leftGroup == true

        switch conversation.type {
        case .p2p:
            return facts

        case .room:
            let room = try? rooms.get(id: conversation.targetId)
            facts.isOwner = room?.isOwner(liveFid) ?? false
            facts.isMember = facts.isOwner || (room?.isMember(liveFid) ?? false)
            facts.hasDock = ChatGate.declaresDock(home: room?.home)
            // A closed room is one nobody may write in again, owner
            // included — the same shape as having been removed.
            if room?.isInactive == true { facts.leftGroup = true }

        case .team:
            let team = try? teams.get(id: conversation.targetId)
            facts.isOwner = team?.isOwner(liveFid) ?? false
            facts.isMember = facts.isOwner || (team?.isMember(liveFid) ?? false)
            facts.hasDock = ChatGate.declaresDock(home: team?.home)
            if team?.isActive == false { facts.leftGroup = true }

        case .square:
            let square = try? squares.get(id: conversation.targetId)
            facts.isMember = square?.isMember(liveFid) ?? false
            let pending = facts.isMember ? nil : pendingSquareJoin(conversation.targetId)
            facts.hasDock = ChatGate.declaresDock(home: square?.home ?? pending?.home)
            if let pending {
                facts.pendingJoin = pending.isOverdue(now: Date()) ? .stalled : .waiting
            }
        }

        facts.hasSymkey = ChatGate.requiresSymkey(conversation.type)
            ? ((try? symkeys.has(entityId: conversation.targetId)) ?? false)
            : true
        return facts
    }

    /// The room protocol. Computed so it always carries the *live*
    /// identity's privkey — a sub-identity joins rooms as itself, and a
    /// service holding the main's key would open its shared keys with
    /// the wrong one.
    public var roomService: RoomService {
        get throws {
            RoomService(rooms: rooms, symkeys: symkeys, keyLedger: keyLedger)
                .withPrivkey(try livePrikey())
        }
    }

    /// Who may make a team's key. No privkey needed: a team's keys are
    /// minted and sealed *outward*, and opening one that arrives is
    /// ``SignalRouter``'s job.
    public var teamKeys: TeamKeyService {
        TeamKeyService(teams: teams, symkeys: symkeys, keyLedger: keyLedger)
    }

    /// The bytes behind a team's `consensusId` — writing one, putting it
    /// on the team's DISK, and reading it back.
    ///
    /// **The DISK resolver is wired here and nowhere else**, for the same
    /// reason ``publishBody``'s is: a team's document lives on *its* DISK,
    /// which is a server this identity may otherwise never talk to, and
    /// opening connections is the app shell's job. The route is the one
    /// the whole family uses — the plaintext `(sid)` in the team's `home`,
    /// resolved through the chain to a URL, then a client from
    /// ``dockRegistry``, which already holds one connection per server and
    /// so does not open a second socket to a host we are also DOCKing at.
    public var teamConsensus: TeamConsensus {
        let resolver = self.homeServices
        let registry = self.dockRegistry
        let ownDisk = self.disk
        let ownSid = try? preferences.load().preferredDiskServiceSid
        return TeamConsensus(files: files, hats: hats) { sid in
            // Our own DISK is already connected; going round the
            // resolver for it would be a lookup to reach ourselves.
            if let ownSid, ownSid == sid { return ownDisk }
            guard let url = await resolver.resolve(HomeServiceResolver.sidPrefix + sid),
                  let client = await registry.client(for: url)
            else { return nil }
            return DiskService(fapi: client)
        }
    }

    /// Teams waiting on this identity's `agree consensus`. Written by
    /// the team sync; read by the pane that offers to sign.
    public lazy var consensusSignatures: ConsensusSignaturesStore =
        ConsensusSignaturesStore(kv: storage)

    /// Teams we own whose key is due a rotation because members left
    /// (FIMP4V3 §3.3). Written by the team sync; read by the Teams tab.
    public lazy var keyRotations: KeyRotationRemindersStore =
        KeyRotationRemindersStore(kv: storage)

    /// A member's public key, as fresh as this device can answer without
    /// a round-trip — what a key share is sealed to.
    public func knownPubkey(of fid: String) throws -> Data? {
        if let known = try contacts.get(fid: fid)?.pubkey { return known }
        return try keys.pubkey(forFid: fid)
    }

    /// A FID's public key from wherever it can be had: our own key for
    /// our own FID (nobody carves themselves a contact), then the address
    /// book, then the chain. Nil only when the FID has never signed
    /// anything, so there is nothing to seal to.
    public func resolvePubkey(of fid: String, timeoutMs: Int = 10_000) async -> Data? {
        if fid == liveFid, let privkey = try? livePrikey() {
            return try? Secp256k1.publicKey(fromPrivateKey: privkey)
        }
        if let known = (try? knownPubkey(of: fid)) ?? nil { return known }
        let freer = try? await directory.freerByIds([fid], timeoutMs: timeoutMs)[fid]
        return freer?.pubkey.flatMap { Data(fcHex: $0) }
    }

    /// A member's `home` map, which is how we know whether there is
    /// anywhere to leave a message for them.
    ///
    /// **A contact we have never fetched reads as "no home", and that is
    /// the honest answer rather than a pessimistic one**: the check it
    /// feeds only ever decides whether to *queue* an invitation now, and
    /// queueing one for somebody with nowhere to receive it means a
    /// message the outbox retries forever. The owner can share again
    /// once the directory knows them.
    public func knownHome(of fid: String) throws -> [String: String]? {
        try contacts.get(fid: fid)?.home
    }

    /// Reference-mode file layer over ``hats``.
    public lazy var files: FileVault       = FileVault(hats: hats, dataDirectory: dataDirectory)
    public lazy var keys: KeysStore        = KeysStore(kv: storage)
    public lazy var cashes: CashesStore    = CashesStore(kv: storage)
    public lazy var recentActivity: RecentActivityStore = RecentActivityStore(kv: storage)
    public lazy var liveFidInfoCache: LiveFidInfoStore = LiveFidInfoStore(kv: storage)

    /// Asked to approve every transaction before it is signed, when
    /// the identity has that setting on. The app installs a closure
    /// here that raises a modal; leave it nil (tests, headless
    /// callers) and nothing is asked.
    ///
    /// **Held on the session, not passed per call**, because the
    /// signing paths are twenty-odd carve helpers spread across this
    /// file and every pane in the app — a parameter would be one more
    /// thing each of them could forget, and forgetting it silently
    /// disables the confirmation for exactly the operations the user
    /// understands least.
    public var txApprover: TxApprover?

    /// Cached answer for ``confirmBeforeSigning``. ``wallet`` is a
    /// computed property that half the app touches, and decrypting the
    /// preferences row on every touch to re-read one boolean is a
    /// silly amount of work. Cleared by ``reloadPreferences()``, which
    /// the Settings pane calls when it saves.
    private var confirmBeforeSigningCache: Bool?

    /// True when this identity wants to see transactions before they
    /// are signed. Defaults on, and a preferences read that fails
    /// counts as on: the failure mode of asking too often is a click,
    /// the failure mode of not asking is a spend nobody saw.
    public var confirmBeforeSigning: Bool {
        if let confirmBeforeSigningCache { return confirmBeforeSigningCache }
        let value = ((try? preferences.load())?.confirmBeforeSigning) ?? true
        confirmBeforeSigningCache = value
        return value
    }

    /// Drop anything cached from the preferences row. Call after
    /// writing preferences through ``preferences`` directly.
    public func reloadPreferences() {
        confirmBeforeSigningCache = nil
    }

    /// The approver the wallet actually gets. With confirmation on, every
    /// transaction is shown. With it off, only one that pays a nobody or
    /// spends from one: turning the dialog off is a choice about routine
    /// spends, not about handing coins to a key anyone holds. See
    /// `NOBODY_SPEC.md`.
    private var effectiveApprover: TxApprover? {
        guard let txApprover else { return nil }
        let base: TxApprover
        if confirmBeforeSigning {
            base = txApprover
        } else {
            let directory = self.directory
            base = { preview in
                let registry = NobodyRegistry.shared
                await registry.resolve(preview.nobodyCandidates, retryFailed: true) { fids in
                    await directory.nobodyFids(among: fids)
                }
                guard preview.involvesNobody(in: registry) else { return .approve }
                return await txApprover(preview)
            }
        }
        let gate = approvalGate
        return { preview in await gate.decide(preview, base) }
    }

    /// Holds the grant of ``carveTogether(then:note:_:)`` while it runs.
    private let approvalGate = PairedApprovalGate()

    /// Runs two carves under one approval: the first transaction `body`
    /// signs is shown as usual, with `note`; once it is approved, the next
    /// one is signed without asking, provided it carves the FEIP protocol
    /// `then` and pays no one. Anything else in between is asked as usual.
    /// For a work and the cover image it names.
    public func carveTogether<T>(then follower: FeipProtocol, note: String,
                                 _ body: () async throws -> T) async throws -> T {
        let grant = approvalGate.open(follower: follower.protocolName, note: note)
        defer { approvalGate.close(grant) }
        return try await body()
    }

    /// Publishes `file` as a FEIP24 Image to be another work's cover:
    /// onto DISK first, then carved. Returns the Image's id, the carve's
    /// txid, which is known as soon as it is broadcast.
    public func publishCoverImage(at file: URL, title: String, lang: String?, authors: [String]?) async throws -> String {
        let did = try await publishBody.storeFile(at: file)
        let mime = UTType(filenameExtension: file.pathExtension)?.preferredMIMEType
        return try await carveMediaPublishOnChain(kind: .image, title: title, did: did, lang: lang,
                                                  authors: authors, format: mime).id
    }

    /// Computed (not lazy) so ``setFapi(_:)`` is picked up the next
    /// time something asks for the wallet. WalletService is a struct;
    /// constructing it is essentially a Foundation pointer copy.
    public var wallet: WalletService {
        wallet(over: fapi)
    }

    /// The same wallet, talking to a different server. For a top-up
    /// whose broadcast has to go through the one server that granted it
    /// a free pass — see ``payDockTopUp(_:amount:feePerByte:timeoutMs:)``.
    func wallet(over server: any FapiCalling) -> WalletService {
        WalletService(
            fapi: server, cashes: cashes, recentActivity: recentActivity,
            approve: effectiveApprover
        )
    }

    /// Identity-directory lookups (`base.freerByIds`). Computed so a
    /// `setFapi(_:)` swap is picked up immediately.
    public var directory: DirectoryService {
        DirectoryService(fapi: fapi, cids: cidBook)
    }

    /// Every CID this identity has seen on chain, with its owner — see ``CidBook``.
    public lazy var cidBook: CidBook = CidBook(
        store: TypedStore(kv: storage, namespace: CidBook.namespace)
    )

    /// A payee typed as a FID or a CID, as the FID to pay. A CID is looked up
    /// in Contacts, then the ``CidBook``, then on chain.
    public func resolvePayee(_ input: String) async throws -> PayeeResolver.Resolved {
        let contacts = (try? self.contacts.all()) ?? []
        let book = cidBook
        let directory = self.directory
        return try await PayeeResolver.resolve(input, known: { cid in
            if let c = contacts.first(where: { $0.cid == cid || $0.usedCids?.contains(cid) == true }) {
                return .init(fid: c.id, currentCid: c.cid)
            }
            return book.owner(ofCid: cid).map { .init(fid: $0, currentCid: book.currentCid(ofFid: $0)) }
        }, lookUp: { cid in try await directory.freersUsingCid(cid) })
    }

    // MARK: - live FID on-chain stats

    /// The cached on-chain record for the live FID, or an empty one if
    /// this identity has never been fetched. Never throws upward: a
    /// missing or undecodable cache row is a blank bar, not an error
    /// screen.
    public func cachedLiveFidInfo() -> LiveFidInfo {
        (try? liveFidInfoCache.get(fid: liveFid)) ?? LiveFidInfo(fid: liveFid)
    }

    /// Fetch the live FID's on-chain record and fold it into the cache.
    ///
    /// One `base.freerByIds` call covers everything the FID bar shows —
    /// balance, cash count, CD, weight, reputation, hot, CID and the
    /// nobody flag — which is why the bar does not also call
    /// `base.balanceByIds`. Both read the same chain index, so a second
    /// call would buy nothing but latency.
    ///
    /// A FID with no on-chain record yet is not an error: `freerByIds`
    /// simply omits it, and the cached row is stamped as fetched so the
    /// bar stops showing a spinner.
    @discardableResult
    public func refreshLiveFidInfo(timeoutMs: Int = 5_000) async throws -> LiveFidInfo {
        let fid = liveFid
        let (found, bestHeight) = try await directory.freerByIdsWithHeight([fid], timeoutMs: timeoutMs)
        let base = (try? liveFidInfoCache.get(fid: fid)) ?? LiveFidInfo(fid: fid)
        var updated: LiveFidInfo
        if let freer = found[fid] {
            updated = base.merging(freer)
        } else {
            var stamped = base
            stamped.fetchedAt = Date()
            updated = stamped
        }
        if let bestHeight { updated.bestHeight = bestHeight }
        // A CID or home carve the chain now shows has nothing left to wait for.
        _ = try? pendingIdentityCarves.reconcile(fid: fid, info: updated)
        try liveFidInfoCache.upsert(updated)
        // A CID is the one value from that reply worth writing back into
        // the KeyInfo. Everything else ticks; this is a name someone
        // registered, and the identity chooser needs it before any
        // Setting is decrypted. The write is guarded, so the ordinary
        // case — a CID that has not changed, or was never there — costs
        // nothing.
        try? persistCid(updated.cid, forFid: fid)
        return updated
    }

    /// Fold a freshly-seen CID into the stored ``KeyInfo``, in both
    /// places a main FID's identity lives. No-ops unless it changed.
    private func persistCid(_ cid: String?, forFid fid: String) throws {
        let trimmed = cid?.trimmingCharacters(in: .whitespacesAndNewlines)
        let value = (trimmed?.isEmpty ?? true) ? nil : trimmed
        guard var info = setting.keyInfoMap[fid], info.cid != value else { return }
        info.cid = value
        setting.keyInfoMap[fid] = info
        try saveSetting()
        if fid == mainFid {
            do {
                try configureSession.setMainCid(value, fid: fid)
            } catch {
                throw Failure.underlying(error)
            }
        }
    }

    /// On-chain secret sync (`base.search` over entity `secret`).
    /// Computed so a `setFapi(_:)` swap is picked up immediately.
    public var secretService: SecretService {
        SecretService(fapi: fapi)
    }

    /// On-chain mail sync (`base.search` over entity `mail`).
    public var mailService: MailService {
        MailService(fapi: fapi)
    }

    /// The chain-wide activity feed (`base.search` over entity `news`).
    /// Needs no key — see ``NewsService``.
    public var newsService: NewsService {
        NewsService(fapi: fapi)
    }

    /// On-chain rating history (`base.search` over entity
    /// `reputation_history`). Needs no key — who rated whom, and by how
    /// much, is public by construction. See ``ReputationService``.
    public var reputationService: ReputationService {
        ReputationService(fapi: fapi)
    }

    /// On-chain rating history for the ten ratable records
    /// (`base.search` over `protocol_history`, `text_history` and the
    /// rest). Needs no key, for the same reason ``reputationService``
    /// does not. See ``RatingService``.
    public var ratingService: RatingService {
        RatingService(fapi: fapi)
    }

    /// On-chain proof reads (`base.search` over entity `proof`).
    /// Needs no key either — a proof is public by construction.
    public var proofService: ProofService {
        ProofService(fapi: fapi)
    }

    /// On-chain protocol-registry reads (`base.search` over entity
    /// `protocol`). Needs no key, and unlike ``proofService`` the index
    /// is chain-wide: the point of a registry is looking up what other
    /// people published.
    public var protocolService: ProtocolService {
        ProtocolService(fapi: fapi)
    }

    /// On-chain code-registry reads (`base.search` over entity `code`).
    /// Chain-wide and key-free for the same reasons as
    /// ``protocolService``: a published implementation is public, and
    /// the point of the index is looking up other people's.
    public var codeService: CodeService {
        CodeService(fapi: fapi)
    }

    /// Chain reads over the `service` index for the Service pane.
    /// Named `serviceRegistry` rather than `serviceService`; see the
    /// type's note on why it is separate from ``directory``.
    public var serviceRegistry: ServiceRegistry {
        ServiceRegistry(fapi: fapi)
    }

    /// Chain reads over the `app` index for the Apps pane.
    public var appService: AppService {
        AppService(fapi: fapi)
    }

    /// On-chain token reads (`base.search` over entities `token`,
    /// `token_holder` and `token_history`). Needs no key — a token
    /// ledger is public, so a watch-only identity can watch a balance
    /// it cannot move.
    public var tokenService: TokenService {
        TokenService(fapi: fapi)
    }

    /// DISK endpoints of the configured FAPI service.
    public var disk: DiskService {
        DiskService(fapi: fapi)
    }

    /// The two-HAT upload/download flows over ``disk``, ``hats`` and
    /// ``files``. Computed so a `setFapi(_:)` swap is picked up.
    ///
    /// `serviceSid` tags new uploads with a `(sid)` location, which
    /// survives the server changing address; it comes from the saved
    /// preferences when the user has pinned a DISK provider.
    public var hatSync: HatSyncService {
        HatSyncService(
            disk: disk,
            hats: hats,
            files: files,
            serviceSid: try? preferences.load().preferredDiskServiceSid,
            serviceUrl: try? preferences.load().preferredFapiService
        )
    }

    // MARK: - mutating fapi

    /// Replace the active FAPI client. Used by the app shell after
    /// the user saves new server settings — the previous client (and
    /// its underlying transport) is released and the next call to
    /// `wallet`/`fapi` uses the new one. The caller is responsible
    /// for closing the *previous* transport if it owns one (the
    /// `ActiveSession` is type-erased to `FapiCalling` and can't
    /// know how to tear it down).
    /// **Every long-lived holder has to be told.** Most services here
    /// are computed properties that read `fapi` afresh, so they pick the
    /// new client up for free. ``homeServices`` is the exception: it is
    /// lazy, because its SID→URL cache has to outlive a send, which
    /// means it captured whatever client existed the first time anyone
    /// touched it — the stub, if a view rendered before the real client
    /// was built. See ``HomeServiceResolver/setFapi(_:)``.
    public func setFapi(_ client: any FapiCalling) {
        self.fapi = client
        homeServices.setFapi(client)
    }

    // MARK: - send convenience

    /// Send from the **live** FID. Throws for watch-only —
    /// callers should fall back to a cold-sign builder (Phase 8).
    /// `using` names the exact cashes to spend — the Cash pane's
    /// Send, where the user ticked them. Leave it nil for the Send
    /// pane, which lets coin selection decide.
    @discardableResult
    public func sendFromLive(
        to toFid: String,
        amount: Int64,
        feePerByte: Int64 = 1,
        useCache: Bool = false,
        using chosenInputs: [Cash]? = nil,
        timeoutMs: Int = 10_000
    ) async throws -> WalletService.SendResult {
        let priv = try livePrikey()
        return try await wallet.send(
            fromAddress: liveFid, privkey: priv,
            to: toFid, amount: amount,
            feePerByte: feePerByte,
            useCache: useCache,
            using: chosenInputs,
            timeoutMs: timeoutMs
        )
    }

    /// Build (but don't sign or broadcast) a send from the **live**
    /// FID — the cold-sign path for watch-only identities. Works for
    /// any live FID; ``canSign`` tells the UI which button to show.
    public func buildUnsignedSendFromLive(
        to toFid: String,
        amount: Int64,
        feePerByte: Int64 = 1,
        useCache: Bool = false,
        using chosenInputs: [Cash]? = nil,
        timeoutMs: Int = 10_000
    ) async throws -> WalletService.UnsignedSendResult {
        try await wallet.buildUnsignedSend(
            fromAddress: liveFid,
            to: toFid, amount: amount,
            feePerByte: feePerByte,
            useCache: useCache,
            using: chosenInputs,
            timeoutMs: timeoutMs
        )
    }

    // MARK: - advanced (composed) transaction convenience

    /// Sign and broadcast a composed transaction from the **live**
    /// FID. Throws for watch-only — use
    /// ``buildUnsignedAdvancedFromLive`` there.
    ///
    /// The document's `sender` is forced to the live FID rather than
    /// trusted: an imported one names whoever composed it, and signing
    /// with this key on that document's behalf would build a
    /// transaction whose change goes to a stranger.
    @discardableResult
    public func sendAdvancedFromLive(
        info: RawTxInfo,
        inputCashes: [Cash],
        bestHeight: Int64 = 0,
        timeoutMs: Int = 10_000
    ) async throws -> WalletService.SendResult {
        let priv = try livePrikey()
        var info = info
        info.sender = liveFid
        if info.changeTo == nil { info.changeTo = liveFid }
        return try await wallet.sendAdvanced(
            info: info,
            inputCashes: inputCashes,
            privkey: priv,
            fromAddress: liveFid,
            bestHeight: bestHeight,
            timeoutMs: timeoutMs
        )
    }

    /// The cold-sign half of ``sendAdvancedFromLive``. Needs no key.
    public func buildUnsignedAdvancedFromLive(
        info: RawTxInfo,
        bestHeight: Int64 = 0
    ) throws -> WalletService.UnsignedSendResult {
        var info = info
        info.sender = liveFid
        if info.changeTo == nil { info.changeTo = liveFid }
        return try wallet.buildUnsignedAdvanced(info: info, bestHeight: bestHeight)
    }

    // MARK: - reorg convenience

    /// Split or consolidate the live FID's own cashes. Throws for
    /// watch-only — use ``buildUnsignedReorgFromLive`` there.
    @discardableResult
    public func reorganizeFromLive(
        inputs: [Cash],
        shape: CashReorg.Shape,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> WalletService.ReorgResult {
        let priv = try livePrikey()
        return try await wallet.reorganize(
            fromAddress: liveFid, privkey: priv,
            inputs: inputs, shape: shape,
            feePerByte: feePerByte,
            timeoutMs: timeoutMs
        )
    }

    /// The cold-sign half of ``reorganizeFromLive``. Needs no key, so
    /// it works for any live FID.
    public func buildUnsignedReorgFromLive(
        inputs: [Cash],
        shape: CashReorg.Shape,
        feePerByte: Int64 = 1
    ) throws -> WalletService.UnsignedReorgResult {
        try wallet.buildUnsignedReorg(
            fromAddress: liveFid,
            inputs: inputs, shape: shape,
            feePerByte: feePerByte
        )
    }

    // MARK: - contact carving (FEIP CONTACT)

    /// Write `contact`'s editable detail onto the chain, encrypted to
    /// the live FID's own pubkey. Mirrors Android's
    /// `ContactActivity.sendContactOnChain` → `makeAddContactFeip` →
    /// `TxSender.carveSimpleFeip`. When the contact already has a
    /// known carve (``Contact/carveId``), an `update` op targeting it
    /// is carved instead of a duplicate `add`.
    ///
    /// Returns the broadcast txid. The local row is *not* flipped to
    /// on-chain here — the next chain sync picks the carve up once a
    /// block confirms it.
    @discardableResult
    public func carveContactOnChain(
        _ contact: Contact,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let priv = try livePrikey()
        let ownPubkey: Data
        do {
            ownPubkey = try Secp256k1.publicKey(fromPrivateKey: priv)
        } catch {
            throw Failure.underlying(error)
        }
        let detail = try ContactFeip.detailJson(for: contact)
        let cipher = try AsyOneWayCipher.encrypt(
            plaintext: Data(detail.utf8), toPubkey: ownPubkey
        )
        let opJson: String
        if let carveId = contact.carveId, !carveId.isEmpty {
            opJson = try ContactFeip.updateOp(contactId: carveId, cipher: cipher)
        } else {
            opJson = try ContactFeip.addOp(cipher: cipher)
        }
        let feipJson = ContactFeip.envelope(opJson: opJson)
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: feipJson,
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        return result.remoteTxid
    }

    /// Carve a `delete` op deactivating the given carve records.
    /// Returns the broadcast txid. Callers usually also remove the
    /// local row; the next sync would do it anyway once the delete
    /// confirms.
    @discardableResult
    public func carveContactDeleteOnChain(
        carveIds: [String],
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let priv = try livePrikey()
        let feipJson = ContactFeip.envelope(
            opJson: try ContactFeip.deleteOp(contactIds: carveIds)
        )
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: feipJson,
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        return result.remoteTxid
    }

    // MARK: - multisig co-signing

    /// Propose a spend from a multisig group: pick its coins, price the
    /// transaction, and produce the document its members will sign.
    ///
    /// Nothing is signed here and nothing is reserved — a proposal is
    /// just a description until m members have agreed to it. The
    /// proposer need not be one of them.
    ///
    /// The group's coins are watch-only from this wallet's point of
    /// view (nobody holds a key to a 3… address), so this reuses the
    /// same cold-sign document the watch-only Send path builds, then
    /// repairs anything the chain left off the inputs.
    public func proposeMultisigSpend(
        groupFid: String,
        to recipient: String,
        amount: Int64,
        feePerByte: Int64 = 1,
        useCache: Bool = false,
        timeoutMs: Int = 10_000
    ) async throws -> RawTxInfo {
        guard let group = multisigGroup(for: groupFid) else {
            throw Failure.unknownLive(fid: groupFid)
        }
        let unsigned = try await wallet.buildUnsignedSend(
            fromAddress: groupFid,
            to: recipient,
            amount: amount,
            feePerByte: feePerByte,
            useCache: useCache,
            timeoutMs: timeoutMs
        )
        var info = unsigned.info
        info.inputs = try Self.repairMultisigRedeemScripts(info.inputs ?? [], group: group)
        info.senderMultisig = group
        return info
    }

    /// Fill in the redeem script on any input that arrived without one.
    ///
    /// A multisig input is unsignable without it, and the index does
    /// not always carry it. It is reconstructible because the script is
    /// a function of the group and the input's own lock time — the same
    /// repair ``AdvancedTxBuilder/fillMissingRedeemScripts(_:)`` does
    /// for single-sig CLTV.
    static func repairMultisigRedeemScripts(
        _ slots: [RawTxInfo.Slot], group: Multisig
    ) throws -> [RawTxInfo.Slot] {
        try slots.map { slot in
            guard slot.redeemScript == nil || slot.redeemScript?.isEmpty == true
            else { return slot }
            var repaired = slot
            let lock = (slot.lockTime ?? 0) > 0 ? slot.lockTime : nil
            repaired.redeemScript = try group.redeemScript(lockTime: lock)
            return repaired
        }
    }

    /// Add this Setting's main FID to a co-sign document.
    ///
    /// Signing is deliberately keyed on the **main** FID rather than
    /// the live one: the multisig entry itself holds no key, so living
    /// as the group and asking it to sign is a contradiction — the
    /// signature that satisfies the group comes from a member, and the
    /// member this Setting can act as is its main.
    public func signMultisigDocument(_ info: RawTxInfo) throws -> RawTxInfo {
        var priv = try mainPrikey()
        defer { priv.resetBytes(in: 0..<priv.count) }
        return try MultisigCosign.sign(info, privkey: priv)
    }

    /// Assemble a document that has reached its threshold and broadcast
    /// it. Returns the txid.
    @discardableResult
    public func broadcastMultisigDocument(
        _ info: RawTxInfo, timeoutMs: Int = 10_000
    ) async throws -> String {
        let serialized = try MultisigCosign.assemble(info)
        return try await wallet.broadcastRaw(serialized, timeoutMs: timeoutMs)
    }

    // MARK: - master carving (FEIP Master)

    /// Name `masterFid` as this main FID's master, on chain.
    ///
    /// **This publishes the main FID's private key.** Sealed to the
    /// master's pubkey, but published: the cipher goes into a permanent
    /// OP_RETURN that anyone can read, and whoever holds the master's
    /// private key can open it. From the moment it confirms, the master
    /// can spend this FID's coins, sign as it, and read everything ever
    /// encrypted to it. See ``MasterFeip`` for the protocol's own words
    /// on that.
    ///
    /// **It cannot be undone, or redone.** FEIP6 is write-once: the parser
    /// rejects a master carve from a FID whose record already names one,
    /// so the first master is the only master, and it keeps the key it was
    /// given. This checks the chain first and throws
    /// ``Failure/masterAlreadySet(master:)`` rather than pay for a carve
    /// that would be ignored. Callers must still put the consequence in
    /// front of the user before calling — the tx-approval dialog shows a
    /// fee and a payload, which is not the same warning.
    ///
    /// Mirrors Android's `SetMasterActivity.confirmSetMaster` →
    /// `FeipHandler.masterSet` → `TxSender.carveSimpleFeip`, with two
    /// checks Android leaves to its UI: the pubkey must actually be
    /// `masterFid`'s, and the master may not be the FID itself.
    ///
    /// On a successful broadcast the local `master` field is written so
    /// the person menu reflects it at once; the chain record is what
    /// counts, and the next sync re-reads it.
    @discardableResult
    public func carveMasterOnChain(
        masterFid: String,
        masterPubkey: Data,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        // A master belongs to the main FID: the key being sealed is the
        // main's, and the carve is paid and signed by it. Living as a
        // sub-identity while doing this would carve from the wrong FID.
        guard liveFid == mainFid else {
            throw Failure.masterNeedsMain(live: liveFid)
        }
        guard masterFid != mainFid else {
            throw Failure.masterIsSelf(fid: masterFid)
        }
        // The FID must be the one this pubkey hashes to. Without this a
        // mixed-up pair would seal the private key to a stranger, and
        // the carve would look correct on chain while having handed the
        // identity to whoever holds *that* key.
        let derived: String
        do {
            derived = try FchAddress(publicKey: masterPubkey).fid
        } catch {
            throw Failure.underlying(error)
        }
        guard derived == masterFid else {
            throw Failure.masterPubkeyMismatch(fid: masterFid, derived: derived)
        }
        // The chain, not the local KeyInfo: that is written on broadcast,
        // so it can name a master whose carve never landed.
        let onChain = try await directory.freerByIds([mainFid], timeoutMs: timeoutMs)[mainFid]?.master
        if let existing = onChain?.trimmingCharacters(in: .whitespaces), !existing.isEmpty {
            throw Failure.masterAlreadySet(master: existing)
        }

        var priv = try mainPrikey()
        defer { priv.resetBytes(in: 0..<priv.count) }

        let cipher = try AsyOneWayCipher.encrypt(plaintext: priv, toPubkey: masterPubkey)
        let opJson = try MasterFeip.setOp(master: masterFid, cipherPriKey: cipher)
        let feipJson = MasterFeip.envelope(opJson: opJson)
        let result = try await wallet.carve(
            fromAddress: mainFid, privkey: priv,
            opReturn: feipJson,
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )

        try? pendingIdentityCarves.record(PendingIdentityCarve(
            fid: mainFid, kind: .master, master: masterFid, txid: result.remoteTxid,
            broadcastAt: Int64(Date().timeIntervalSince1970 * 1000)
        ))
        // Broadcast succeeded — record it locally so the menu stops
        // saying "not set" before the next sync runs.
        if var info = setting.keyInfoMap[mainFid] {
            info.master = masterFid
            setting.keyInfoMap[mainFid] = info
            try saveSetting()
        }
        return result.remoteTxid
    }

    // MARK: - secret carving (FEIP Secret)

    /// Write a secret's detail onto the chain, encrypted to the live
    /// FID's own pubkey. Mirrors Android's `CreateSecretActivity.
    /// carveSecret` → `makeAddSecretFeip` → `TxSender.carveSimpleFeip`.
    /// `content` is passed explicitly because the stored row holds only
    /// the cipher — callers decrypt (or still have the fresh input)
    /// before carving. Carves an `update` op when the secret already
    /// has a known carve id.
    ///
    /// Returns the broadcast txid; the caller re-keys/refreshes the
    /// local row (the next sync merges by that txid).
    @discardableResult
    public func carveSecretOnChain(
        _ secret: Secret,
        content: String,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let priv = try livePrikey()
        let ownPubkey: Data
        do {
            ownPubkey = try Secp256k1.publicKey(fromPrivateKey: priv)
        } catch {
            throw Failure.underlying(error)
        }
        let detail = try SecretFeip.detailJson(
            type: secret.type, title: secret.title,
            content: content, memo: secret.memo
        )
        let cipher = try AsyOneWayCipher.encrypt(
            plaintext: Data(detail.utf8), toPubkey: ownPubkey
        )
        let opJson: String
        if let carveId = secret.carveId, !carveId.isEmpty {
            opJson = try SecretFeip.updateOp(secretId: carveId, cipher: cipher)
        } else {
            opJson = try SecretFeip.addOp(cipher: cipher)
        }
        let feipJson = SecretFeip.envelope(opJson: opJson)
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: feipJson,
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        return result.remoteTxid
    }

    // MARK: - mail (Phase 9.1.3)

    /// What it will cost to mail someone, and whether we can at all.
    ///
    /// Produced before the user writes anything, because both of its
    /// answers change the shape of the compose screen: an unknown
    /// pubkey means the mail cannot be encrypted *at all*, and a fee
    /// over the limit means it will not be sent. Finding either out
    /// after the user has typed a page is the wrong order.
    public struct MailQuote: Sendable {
        public let recipientFid: String
        /// Nil when the FID has never published a pubkey — nothing has
        /// ever been signed from it — so there is nothing to encrypt to.
        public let recipientPubkey: Data?
        public let fee: NoticeFee.Decision
        /// The fee as the recipient published it (coins), for display.
        public let publishedNoticeFee: String?

        public var canSend: Bool { recipientPubkey != nil && fee.satoshis != nil }
    }

    /// Look up a recipient's on-chain record and decide the notice fee.
    ///
    /// `replyingTo` is the mail being answered, if any: its
    /// ``Mail/noticeFee`` is what that correspondent paid us, which the
    /// pay-back rule may match. Pass nil for a fresh mail.
    public func quoteMail(
        to recipientFid: String,
        replyingTo: Mail? = nil,
        timeoutMs: Int = 10_000
    ) async throws -> MailQuote {
        let freer = try? await directory.freerByIds([recipientFid], timeoutMs: timeoutMs)[recipientFid]
        let prefs = (try? preferences.load()) ?? .defaults

        let fee = NoticeFee.decide(
            recipientNoticeFee: freer?.noticeFee,
            maxPayingSats: prefs.maxPayingNoticeFeeSats ?? NoticeFee.defaultMaxPayingSats,
            payBack: prefs.payBackNoticeFee ?? true,
            receivedNoticeFeeSats: replyingTo?.noticeFee
        )
        return MailQuote(
            recipientFid: recipientFid,
            recipientPubkey: freer?.pubkey.flatMap { Data(fcHex: $0) },
            fee: fee,
            publishedNoticeFee: freer?.noticeFee
        )
    }

    /// A mail that has been broadcast.
    public struct SentMail: Sendable {
        public let txid: String
        /// The stored row: sealed, id = the carve txid.
        public let mail: Mail
        public let noticeFeePaidSats: Int64
    }

    /// Encrypt, carve, and store a mail. The carve pays the recipient —
    /// that payment is how the mail is addressed, not a courtesy — so
    /// this goes through ``WalletService/carve(fromAddress:privkey:opReturn:payTo:payAmount:feePerByte:useCache:timeoutMs:)``
    /// rather than the paymentless path contacts and secrets use.
    ///
    /// Takes a ``MailQuote`` rather than a raw amount so a fee the user
    /// declined cannot be paid by a caller that forgot to check: a
    /// `.refuse` decision has no satoshi value to spend.
    public func sendMailOnChain(
        quote: MailQuote,
        content: String,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> SentMail {
        guard let feeSats = quote.fee.satoshis else {
            guard case let .refuse(requested, limit) = quote.fee else {
                throw Failure.underlying(MailFailure.noFee)
            }
            throw Failure.underlying(MailFailure.feeOverLimit(requested: requested, limit: limit))
        }
        guard let recipientPubkey = quote.recipientPubkey else {
            throw Failure.underlying(MailFailure.recipientHasNoPubkey(quote.recipientFid))
        }
        let priv = try livePrikey()

        var mail = Mail(from: liveFid, to: quote.recipientFid, content: content)
        try mail.encryptContent(privkey: priv, recipientPubkey: recipientPubkey)
        guard let cipher = mail.cipher else {
            throw Failure.underlying(MailFailure.noFee)
        }
        // Throws before anything is broadcast when the body is too big
        // for an OP_RETURN.
        let feipJson = try MailFeip.sendCarve(cipher: cipher)

        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: feipJson,
            payTo: quote.recipientFid, payAmount: feeSats,
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )

        // Android's post-broadcast stamping: the id becomes the txid,
        // `onChain` stays nil (broadcast ≠ confirmed), and lastHeight
        // takes the sentinel so the mail sits at the top of the list
        // until a sync replaces it with a real height.
        mail.id = result.remoteTxid
        mail.onChain = nil
        mail.birthTime = Int64(Date().timeIntervalSince1970)
        mail.lastHeight = MailsStore.unconfirmedHeight
        mail.noticeFee = feeSats
        mail.unread = false
        mail.active = true
        try mails.upsert(mail)

        return SentMail(txid: result.remoteTxid, mail: mail, noticeFeePaidSats: feeSats)
    }

    /// Publish what this FID charges to receive mail (FEIP `NoticeFee`,
    /// sn 10). Pays nobody — it is a statement about us, not a message.
    ///
    /// There is no delete op: republishing overwrites, and `0` is how
    /// you stop charging. Note that a fee only takes effect for senders
    /// once the carve confirms *and* their client re-reads your record,
    /// so raising it is not retroactive against mail already in flight.
    @discardableResult
    public func carveNoticeFeeOnChain(
        satoshis: Int64,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let priv = try livePrikey()
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: try NoticeFeeFeip.carve(satoshis: satoshis),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        return result.remoteTxid
    }

    // MARK: - identity carving (FEIP CID, FEIP Home)

    /// What registering `name` as the live FID's CID would produce, read
    /// against the chain now. The FID's own `usedCids` come fresh from the
    /// index rather than the cache: they decide the four-CID limit, and a
    /// CID registered from another device since the last refresh counts.
    public func previewCid(name: String, timeoutMs: Int = 10_000) async throws -> CidFeip.Preview {
        let fid = liveFid
        let own = try await directory.freerByIds([fid], timeoutMs: timeoutMs)[fid]
        let directory = self.directory
        return try await CidFeip.preview(
            name: name, fid: fid, ownUsedCids: own?.usedCids ?? []
        ) { cid in
            try await directory.fidUsingCid(cid, timeoutMs: timeoutMs)
        }
    }

    /// Carve FEIP3 `register` for `name` from the live FID. The wallet's
    /// carve path already refuses to build one that destroys less than the
    /// CDD the chain requires, so a too-young wallet fails here, before
    /// paying, rather than on the parser.
    ///
    /// The broadcast is recorded in ``pendingIdentityCarves`` so no screen
    /// offers the same carve again while it confirms.
    @discardableResult
    public func carveCidOnChain(
        name: String,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000,
        now: Date = Date()
    ) async throws -> String {
        let fid = liveFid
        let opReturn = try CidFeip.register(name: name)
        let priv = try livePrikey()
        let result = try await wallet.carve(
            fromAddress: fid, privkey: priv,
            opReturn: opReturn,
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        try? pendingIdentityCarves.record(PendingIdentityCarve(
            fid: fid, kind: .cid, name: name, txid: result.remoteTxid,
            broadcastAt: Int64(now.timeIntervalSince1970 * 1000)
        ))
        return result.remoteTxid
    }

    /// Carve FEIP9 `register` setting the live FID's DOCK, DISK and/or CALL.
    ///
    /// `register` replaces the whole map, so the map carved is the one the
    /// chain holds now with these laid over it — read fresh, because a
    /// cached copy missing an entry added elsewhere would erase it. A nil
    /// or blank value leaves that entry as it is; `removeCall` takes the
    /// CALL entry out. Throws ``Failure/homeUnchanged`` when the chain
    /// already says this.
    @discardableResult
    public func carveHomeOnChain(
        base: HomeEntry? = nil,
        dock: String?,
        disk: HomeEntry?,
        call: String? = nil,
        removeCall: Bool = false,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000,
        now: Date = Date()
    ) async throws -> String {
        let fid = liveFid
        let stored = try await directory.freerByIds([fid], timeoutMs: timeoutMs)[fid]?.home
        let priv = try livePrikey()
        // A private BASE or DISK is sealed to this FID's own pubkey.
        let pubkey = try Secp256k1.publicKey(fromPrivateKey: priv)
        guard let home = try HomeFeip.planned(
            over: stored, base: base, dock: dock, disk: disk,
            call: call, removeCall: removeCall, prikey: priv, pubkey: pubkey
        ) else {
            throw Failure.homeUnchanged
        }
        let opReturn = try HomeFeip.register(home: home)
        let result = try await wallet.carve(
            fromAddress: fid, privkey: priv,
            opReturn: opReturn,
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        try? pendingIdentityCarves.record(PendingIdentityCarve(
            fid: fid, kind: .home, home: home, txid: result.remoteTxid,
            broadcastAt: Int64(now.timeIntervalSince1970 * 1000)
        ))
        return result.remoteTxid
    }

    /// What this FID currently publishes as its notice fee, in satoshis,
    /// or nil if it publishes none. Read from the chain rather than
    /// remembered locally: the carve may have been made from another
    /// device, and a stale local copy would mislead about what senders
    /// are actually being charged.
    public func publishedNoticeFee(timeoutMs: Int = 10_000) async throws -> Int64? {
        let freer = try await directory.freerByIds([liveFid], timeoutMs: timeoutMs)[liveFid]
        return NoticeFee.satoshis(coinString: freer?.noticeFee)
    }

    /// Carve a `delete` (or `recover`) op over the given mail carve ids.
    /// Pays nobody — only a `send` addresses anyone.
    @discardableResult
    public func carveMailDeleteOnChain(
        mailIds: [String],
        recover: Bool = false,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let priv = try livePrikey()
        let opJson = recover
            ? try MailFeip.recoverOp(mailIds: mailIds)
            : try MailFeip.deleteOp(mailIds: mailIds)
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: MailFeip.envelope(opJson: opJson),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        return result.remoteTxid
    }

    public enum MailFailure: Error, CustomStringConvertible {
        case recipientHasNoPubkey(String)
        case feeOverLimit(requested: Int64, limit: Int64)
        case noFee

        public var description: String {
            switch self {
            case .recipientHasNoPubkey(let fid):
                return String(localized: "\(fid) has never published a pubkey, so there is nothing to encrypt a Cmail to. They need to spend from that FID at least once.")
            case let .feeOverLimit(requested, limit):
                return String(localized: "This FID charges \(NoticeFee.coinString(satoshis: requested)) F to receive Cmail, over your \(NoticeFee.coinString(satoshis: limit)) F limit.")
            case .noFee:
                return String(localized: "the Cmail could not be prepared for sending")
            }
        }
    }

    // MARK: - reputation (FEIP16)

    public enum RateFailure: Error, CustomStringConvertible {
        case rateSelf(fid: String)
        case rateeHasNoRecord(fid: String)
        case weightBelowMinimum(cd: Int64)

        public var description: String {
            switch self {
            case .rateSelf(let fid):
                return String(localized: "\(fid) is the identity you are living as — a FID cannot rate itself.")
            case .rateeHasNoRecord(let fid):
                return String(localized: "\(fid) has no on-chain record yet, and FEIP16 only applies a rating to a FID that has one. The rating would cost the fee and change nothing.")
            case .weightBelowMinimum(let cd):
                return String(localized: "A rating has to destroy at least 1 CoinDay to be counted; \(String(cd)) is below that.")
            }
        }
    }

    /// What a rating is about to do, checked before anything is signed.
    public struct RateQuote: Sendable {
        public let ratee: String
        /// The ratee's record as the chain has it — nil means there is
        /// nothing to rate and ``canRate`` is false.
        public let freer: Freer?
        /// Ratings this identity has already carved against `ratee`.
        /// The protocol has no update op, so a second rating is a
        /// second row rather than a correction: worth saying so before
        /// somebody rates twice by accident.
        public let alreadyRated: [RepuHist]

        public var canRate: Bool { freer != nil }
    }

    /// Look up what is known about `ratee` before rating it, in one
    /// place: does it have a `Freer` at all (without which FEIP16
    /// discards the rating), and have we rated it before.
    public func quoteRating(
        of ratee: String,
        timeoutMs: Int = 10_000
    ) async throws -> RateQuote {
        guard ratee != liveFid else { throw Failure.underlying(RateFailure.rateSelf(fid: ratee)) }
        let freer = try? await directory.freer(byId: ratee, timeoutMs: timeoutMs)
        let mine = (try? await reputationService.ratings(
            by: liveFid, of: ratee, timeoutMs: timeoutMs
        ).ratings) ?? []
        return RateQuote(ratee: ratee, freer: freer, alreadyRated: mine)
    }

    /// Rate another FID good or bad, weighted by the CoinDays this
    /// transaction destroys.
    ///
    /// **Pays nobody.** The ratee is named in the carve's `data.fid`
    /// (see ``ReputationFeip``), so a rating is a statement about
    /// someone rather than a transfer to them — the same shape as a
    /// notice-fee carve, not a mail. Its costs are the miner fee and
    /// the CoinDays.
    ///
    /// `weightCd` is the CoinDays the rating should carry: the delta
    /// applied to the ratee's ``Freer/reputation`` is `±cdd`, so this
    /// is the whole force of the opinion. Coin selection treats it as a
    /// floor and may exceed it — whichever cashes it takes, the
    /// approval sheet shows the CoinDays that will actually be
    /// destroyed before anything is signed, and that number is the one
    /// that counts.
    ///
    /// Refuses three ways before spending anything: rating yourself,
    /// rating a FID with no chain record (the parser would drop it),
    /// and a weight below the protocol's 1-CoinDay floor. A ratee that
    /// is not an FCH address at all is refused by the builder.
    @discardableResult
    public func rateOnChain(
        ratee: String,
        rate: Rate,
        cause: String? = nil,
        weightCd: Int64 = ContactFeip.cdRequired,
        inputs: [Cash]? = nil,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        guard ratee != liveFid else {
            throw Failure.underlying(RateFailure.rateSelf(fid: ratee))
        }
        guard weightCd >= ContactFeip.cdRequired else {
            throw Failure.underlying(RateFailure.weightBelowMinimum(cd: weightCd))
        }
        // Built before the lookup so a malformed FID fails on the spot
        // rather than after a round trip.
        let opReturn = try ReputationFeip.carve(ratee: ratee, rate: rate, cause: cause)

        // A Freer must exist for the ratee or the operation is dropped
        // with no state change. Checked here rather than left to the
        // chain, because the chain's way of telling you is to take the
        // fee and say nothing.
        let record = try? await directory.freer(byId: ratee, timeoutMs: timeoutMs)
        guard record != nil else {
            throw Failure.underlying(RateFailure.rateeHasNoRecord(fid: ratee))
        }

        let priv = try livePrikey()
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: opReturn,
            feePerByte: feePerByte,
            minimumCd: weightCd,
            inputs: inputs,
            timeoutMs: timeoutMs
        )
        return result.remoteTxid
    }


    // MARK: - record ratings (FEIP 1, 2, 5, 15, 18, 21, 22, 23, 24, 25)

    public enum RecordRateFailure: Error, CustomStringConvertible {
        case noSubject(kind: RatableKind)
        case rateOwnRecord(kind: RatableKind)
        case weightBelowMinimum(cd: Int64)

        public var description: String {
            switch self {
            case .noSubject(let kind):
                return String(localized: "No \(kind.label.lowercased()) was given to rate. A rating names its subject in the payload, and a carve naming an empty one confirms and changes nothing.")
            case .rateOwnRecord(let kind):
                return String(localized: "You are the \(kind.ownerNoun) of this \(kind.label.lowercased()), and the protocol ignores a rating from its own \(kind.ownerNoun). The carve would cost the fee and the CoinDays and change nothing.")
            case .weightBelowMinimum(let cd):
                return String(localized: "A rating has to destroy at least 1 CoinDay to be counted; \(String(cd)) is below that.")
            }
        }
    }

    /// What a record rating is about to do, checked before anything is
    /// signed.
    public struct RecordRateQuote: Sendable {
        public let kind: RatableKind
        public let subjectId: String
        /// True when the live FID is the record's owner or publisher,
        /// whose rating every one of the ten parsers discards.
        public let isOwnRecord: Bool
        /// Ratings this identity has already carved against this
        /// record. None of the ten protocols has an un-rate op, so a
        /// second rating is a second row that moves the mean again
        /// rather than a correction — worth saying before somebody
        /// rates twice by accident.
        public let alreadyRated: [RatingHist]

        public var canRate: Bool { !isOwnRecord }
    }

    /// Look up what is known before rating a record: whether this
    /// identity owns it, and whether it has rated it before.
    ///
    /// `owner` is passed in rather than fetched because every caller
    /// already has the record on screen — the sheets open from a detail
    /// view that just read it.
    public func quoteRecordRating(
        of kind: RatableKind,
        subjectId: String,
        owner: String?,
        timeoutMs: Int = 10_000
    ) async throws -> RecordRateQuote {
        let mine = (try? await ratingService.ratings(
            by: liveFid, of: kind, subjectId: subjectId, timeoutMs: timeoutMs
        ).ratings) ?? []
        return RecordRateQuote(
            kind: kind,
            subjectId: subjectId,
            isOwnRecord: owner.map { $0 == liveFid } ?? false,
            alreadyRated: mine
        )
    }

    /// Rate one of the ten ratable records 0–5, weighted by the
    /// CoinDays this transaction destroys.
    ///
    /// **Pays nobody.** The subject is named in the carve's payload, so
    /// a rating is a statement about a record rather than a transfer to
    /// whoever published it — the same shape as ``rateOnChain(ratee:rate:cause:weightCd:feePerByte:timeoutMs:)``.
    /// Its costs are the miner fee and the CoinDays.
    ///
    /// `weightCd` is what the rating is worth. The ten protocols fold a
    /// rating into the record's `tRate` as a **CDD-weighted mean** —
    /// `tRate ← (tRate·tCdd + rate·cdd) / (tCdd + cdd)` — so this number
    /// is not a formality, it is how far the average moves. Coin
    /// selection treats it as a floor and may exceed it; the approval
    /// sheet shows the CoinDays that will actually be destroyed before
    /// anything is signed, and that is the number that counts.
    ///
    /// `owner` is the record's owner or publisher when the caller knows
    /// it, and rating your own record is refused here rather than left
    /// to the chain — every one of the ten parsers drops it silently,
    /// which is to say it takes the fee and says nothing.
    @discardableResult
    public func carveRecordRateOnChain(
        kind: RatableKind,
        subjectId: String,
        rate: RateScore,
        cause: String? = nil,
        owner: String? = nil,
        weightCd: Int64 = ContactFeip.cdRequired,
        inputs: [Cash]? = nil,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        if let owner, owner == liveFid {
            throw Failure.underlying(RecordRateFailure.rateOwnRecord(kind: kind))
        }
        guard weightCd >= ContactFeip.cdRequired else {
            throw Failure.underlying(RecordRateFailure.weightBelowMinimum(cd: weightCd))
        }

        // Built before anything is spent, so a bad subject id or an
        // over-long cause fails on the spot.
        let opReturn = try Self.rateCarve(
            kind: kind, subjectId: subjectId, rate: rate.rawValue, cause: cause
        )

        let priv = try livePrikey()
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: opReturn,
            feePerByte: feePerByte,
            minimumCd: weightCd,
            inputs: inputs,
            timeoutMs: timeoutMs
        )
        return result.remoteTxid
    }

    /// The carve for one rating, dispatched to the builder that owns
    /// the protocol's spelling.
    ///
    /// The ten builders are not merged behind one signature because the
    /// subject key is the one thing that genuinely differs, and each
    /// builder already enforces its own id guard and size limit. This
    /// switch is where the ``RatableKind`` becomes those calls, and it
    /// is exhaustive so a new ratable protocol cannot be added without
    /// being carved correctly.
    public static func rateCarve(
        kind: RatableKind, subjectId: String, rate: Int, cause: String?
    ) throws -> String {
        // Nine of the ten builders refuse an empty subject themselves;
        // TeamFeip does not, and a `rate` carve naming an empty `tid`
        // confirms, costs the fee and the coin-days, and rates nothing.
        // Guarded here so all ten are covered at one point.
        guard !subjectId.isEmpty else {
            throw Failure.underlying(RecordRateFailure.noSubject(kind: kind))
        }
        switch kind {
        case .protocolSpec:
            return try ProtocolFeip.rateCarve(pid: subjectId, rate: rate, cause: cause)
        case .code:
            return try CodeFeip.rateCarve(codeId: subjectId, rate: rate, cause: cause)
        case .service:
            return try ServiceFeip.rateCarve(sid: subjectId, rate: rate, cause: cause)
        case .app:
            return try AppFeip.rateCarve(aid: subjectId, rate: rate, cause: cause)
        case .team:
            return try TeamFeip.envelope(
                opJson: TeamFeip.rateOp(tid: subjectId, rate: rate, cause: cause)
            )
        case .text:
            return try TextFeip.rateCarve(textId: subjectId, rate: rate, cause: cause)
        case .remark:
            return try RemarkFeip.rateCarve(remarkId: subjectId, rate: rate, cause: cause)
        case .image:
            return try MediaFeip.rateCarve(kind: .image, mediaId: subjectId, rate: rate, cause: cause)
        case .sound:
            return try MediaFeip.rateCarve(kind: .sound, mediaId: subjectId, rate: rate, cause: cause)
        case .video:
            return try MediaFeip.rateCarve(kind: .video, mediaId: subjectId, rate: rate, cause: cause)
        }
    }

    /// How many more UTF-8 bytes of `cause` this rating can carry
    /// before the carve exceeds the OP_RETURN limit. Negative once
    /// over.
    ///
    /// For a live counter under the reason field; ``carveRecordRateOnChain(kind:subjectId:rate:cause:owner:weightCd:feePerByte:timeoutMs:)``
    /// is the authority on whether it fits.
    public static func remainingCauseBytes(
        kind: RatableKind, subjectId: String, rate: RateScore, cause: String
    ) -> Int {
        guard let full = try? rateCarve(
            kind: kind, subjectId: subjectId, rate: rate.rawValue, cause: cause
        ).utf8.count else { return 0 }
        return MailFeip.maxOpReturnSize - full
    }

    // MARK: - group carves

    /// Join a team, agreeing to `consensusId`.
    ///
    /// The consensus id is quoted back in the carve alongside a fixed
    /// sentence, so joining is a signed statement about *which* document
    /// was agreed to. Passing a stale one would sign agreement to
    /// something the team has since replaced, which is why callers
    /// should read it from the team record they just synced rather than
    /// from a cached copy.
    @discardableResult
    public func carveTeamJoinOnChain(
        teamId: String,
        consensusId: String?,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        try await carveGroupOp(
            TeamFeip.envelope(opJson: try TeamFeip.joinOp(tid: teamId, consensusId: consensusId)),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
    }

    /// Leave one or more teams in a single carve — the protocol takes a
    /// list, and for a paid operation that is the difference between one
    /// fee and several.
    @discardableResult
    public func carveTeamLeaveOnChain(
        teamIds: [String],
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        try await carveGroupOp(
            TeamFeip.envelope(opJson: try TeamFeip.leaveOp(tids: teamIds)),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
    }

    /// Create a team.
    ///
    /// **The team's id is the carve's txid**, which is why nothing is
    /// returned but that: there is no local record to make, and the team
    /// only exists once the transaction confirms and the indexer has
    /// seen it. A row appears here on the next sync, not now.
    ///
    /// `consensusId` names the document members agree to when they join
    /// — the `join` op quotes it, and that quotation in a signed
    /// transaction is what makes agreement a public act rather than a
    /// checkbox. A team created without one has nothing for its members
    /// to agree *to*.
    @discardableResult
    public func carveTeamCreateOnChain(
        stdName: String,
        desc: String? = nil,
        consensusId: String? = nil,
        home: [String: String]? = nil,
        logo: String? = nil,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        try await carveGroupOp(
            TeamFeip.envelope(
                opJson: try TeamFeip.createOp(
                    stdName: stdName, consensusId: consensusId, desc: desc, home: home, logo: logo
                )
            ),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
    }

    /// Create a square. Same shape as a team's create, and the same
    /// caveat about the id — but no consensus document, because a square
    /// has no membership to agree to anything: anyone may join.
    @discardableResult
    public func carveSquareCreateOnChain(
        name: String,
        desc: String? = nil,
        home: [String: String]? = nil,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        try await carveGroupOp(
            SquareFeip.envelope(
                opJson: try SquareFeip.createOp(name: name, desc: desc, home: home)
            ),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
    }

    /// Change a team's name, consensus document, description, home or
    /// logo — the port of Android's `UpdateTeamActivity`.
    ///
    /// **An update replaces the team's whole editable record** (FEIP18
    /// update): a field the carve leaves out is *removed*, not kept. So
    /// the carve always states the full record. A `nil` argument means
    /// "keep what the team holds", filled from the chain's copy (the
    /// cache if the chain cannot be reached); an empty string or map
    /// means "remove it". `localNames`, `waiters` and `accounts`, which
    /// this app does not edit, are always carried over, so an update
    /// from here never wipes what another client set.
    ///
    /// **The consensus document is the team's constitution, and swapping
    /// it is not a cosmetic edit.** Members joined by signing agreement
    /// to the one that was quoted at the time; naming a different one
    /// here leaves every existing member holding an agreement to a
    /// document the team no longer runs on, which the chain records as
    /// `notAgreeMembers` until each of them carves an `agree consensus`.
    @discardableResult
    public func carveTeamUpdateOnChain(
        teamId: String,
        stdName: String? = nil,
        consensusId: String? = nil,
        desc: String? = nil,
        home: [String: String]? = nil,
        logo: String? = nil,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let fresh = try? await freshTeam(id: teamId, timeoutMs: timeoutMs)
        guard let current = fresh ?? (try? teams.get(id: teamId)) ?? nil else {
            throw Failure.underlying(TeamConsensusFailure.noSuchTeam(teamId))
        }
        guard let name = stdName ?? current.stdName, !name.isEmpty,
              let consensus = consensusId ?? current.consensusId, !consensus.isEmpty
        else {
            // The parser refuses an update without either, after the fee.
            throw Failure.underlying(TeamConsensusFailure.updateNeedsNameAndConsensus(teamId))
        }
        return try await carveGroupOp(
            TeamFeip.envelope(
                opJson: try TeamFeip.updateOp(
                    tid: teamId, stdName: name, consensusId: consensus,
                    desc: desc ?? current.desc,
                    home: home ?? current.home,
                    localNames: current.localNames,
                    waiters: current.waiters,
                    accounts: current.accounts,
                    logo: logo ?? current.logo
                )
            ),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
    }

    /// Change a square's name, description or home — the port of
    /// Android's `UpdateSquareActivity`.
    ///
    /// **The CoinDays are the permission.** A square has no owner, no
    /// manager, and no list of who may rename it: *anyone* may update
    /// one, provided the transaction destroys **more** coin-days than
    /// the last update destroyed. ``Square/cddToUpdate`` is that last
    /// figure, so the price rises every time somebody pays it — which is
    /// the whole of a square's governance, and why nothing here checks
    /// who is asking.
    ///
    /// **The update replaces the whole record** (FEIP19 update), as a
    /// team's does: `nil` keeps what the square holds, an empty string
    /// or map removes it, and the carve always states all three fields.
    ///
    /// The requirement is read from the square's own record, so a caller
    /// cannot forget to pay it; passing it in is for tests and for a
    /// record this device has not synced. The carve must beat it rather
    /// than match it, exactly as Android refuses on
    /// `totalCd <= cddToUpdate`.
    ///
    /// A square nobody has updated yet states no figure, and then the
    /// floor is 1 CD — what any FEIP carve costs — so it never drops
    /// below the rule everything else already obeys.
    @discardableResult
    public func carveSquareUpdateOnChain(
        squareId: String,
        name: String? = nil,
        desc: String? = nil,
        home: [String: String]? = nil,
        cddToUpdate: Int64? = nil,
        inputs: [Cash]? = nil,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let fresh = try? await freshSquare(id: squareId, timeoutMs: timeoutMs)
        let current = fresh ?? (try? squares.get(id: squareId)) ?? nil
        guard let newName = name ?? current?.name, !newName.isEmpty else {
            throw Failure.underlying(GroupService.Failure.squareNameRequired(squareId))
        }
        let required = max(0, cddToUpdate ?? current?.cddToUpdate ?? 0)
        return try await carveGroupOp(
            SquareFeip.envelope(
                opJson: try SquareFeip.updateOp(
                    squareId: squareId, name: newName,
                    desc: desc ?? current?.desc,
                    home: home ?? current?.home
                )
            ),
            feePerByte: feePerByte,
            minimumCd: required + 1,
            inputs: inputs,
            timeoutMs: timeoutMs
        )
    }

    /// Sign a team's **new** consensus document.
    ///
    /// The member's way out of ``Team/notAgreeMembers``, and the only
    /// one besides leaving. Three things the parser will refuse, all
    /// handled here rather than discovered after paying:
    ///
    /// - **The id must be the team's current one.** So it is re-read
    ///   from the chain at the moment of signing, not taken from the
    ///   prompt that raised this: a further change may have landed while
    ///   the member was deciding, and signing the id they were shown
    ///   would carve a fee for a statement about a superseded document.
    /// - **The signer must currently be in `notAgreeMembers`.** An owner
    ///   never is — their update *is* their signature — and a member who
    ///   already signed from another device is not either.
    /// - **The team must be active.**
    ///
    /// Returns the txid. The obligation clears on the next sync, from
    /// the chain, like everything else about it.
    @discardableResult
    public func carveTeamAgreeConsensusOnChain(
        teamId: String,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let fid = liveFid
        guard let team = try await freshTeam(id: teamId, timeoutMs: timeoutMs) else {
            throw Failure.underlying(TeamConsensusFailure.noSuchTeam(teamId))
        }
        guard team.isActive else {
            throw Failure.underlying(TeamConsensusFailure.disbanded(teamId))
        }
        guard let consensusId = team.consensusId, !consensusId.isEmpty else {
            throw Failure.underlying(TeamConsensusFailure.noConsensus(teamId))
        }
        guard team.notAgreeMembers?.contains(fid) ?? false else {
            throw Failure.underlying(TeamConsensusFailure.nothingToSign(teamId: teamId, fid: fid))
        }
        // Keep the cache honest before the carve, so the prompt reflects
        // what we just read even if the carve then fails.
        storeFreshTeam(team)
        return try await carveGroupOp(
            TeamFeip.envelope(
                opJson: try TeamFeip.agreeConsensusOp(tid: teamId, consensusId: consensusId)
            ),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
    }

    /// One team, read from the chain rather than the cache.
    ///
    /// Used wherever being wrong costs a fee: signing a consensus, and
    /// deciding who is already in a team before paying to invite them.
    public func freshTeam(id: String, timeoutMs: Int = 10_000) async throws -> Team? {
        guard !id.isEmpty else { return nil }
        let body = try JSONSerialization.data(
            withJSONObject: ["entity": "team", "ids": [id]], options: [.sortedKeys]
        )
        let reply = try await fapi.call(
            api: DirectoryService.getByIdsApi,
            params: nil, fcdsl: body, binary: nil,
            sid: nil, via: nil, maxCost: nil,
            timeoutMs: timeoutMs
        )
        let resp = reply.response
        if let code = resp.code, code != 0 {
            // 404 = no such team. An ordinary answer for an id that has
            // not confirmed yet, so it is nil rather than a throw.
            if code == 404 { return nil }
            throw Failure.underlying(GroupService.Failure.fapiNonZeroCode(
                api: DirectoryService.getByIdsApi, code: code, message: resp.message
            ))
        }
        guard let data = resp.data,
              let map = try? JSONDecoder().decode([String: Team].self, from: data),
              var team = map[id] ?? map.values.first
        else { return nil }
        // The map key is authoritative: a record whose body omits its
        // own id still has one here.
        if team.id == nil || team.id?.isEmpty == true { team.id = id }
        return team
    }

    /// What an invite carve would actually accomplish, worked out before
    /// it is paid for. See ``carveTeamInviteOnChain(teamId:fids:feePerByte:timeoutMs:)``.
    public struct InvitePlan: Equatable, Sendable {
        /// Genuinely new — the only ones worth carving.
        public let toInvite: [String]
        /// Already the owner or a member. Nothing to do at all.
        public let alreadyIn: [String]
        /// Already invited and not yet joined. Dropped from the carve,
        /// because adding a FID twice to a set is not a second
        /// invitation.
        public let alreadyInvited: [String]

        public var isEmpty: Bool { toInvite.isEmpty }
    }

    /// Work out who an invitation would actually reach.
    ///
    /// **Membership is read from the chain, not the cache**, because the
    /// two failure directions are not symmetrical: including somebody
    /// already in the team wastes a fee, but *excluding* somebody who is
    /// not costs them their invitation and is invisible to everyone. So
    /// a failed read degrades to no filtering — pay the fee rather than
    /// silently drop a person.
    public func planTeamInvite(
        teamId: String, fids: [String], timeoutMs: Int = 10_000
    ) async -> InvitePlan {
        let wanted = fids
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        var seen: Set<String> = []
        let unique = wanted.filter { seen.insert($0).inserted }

        guard let team = (try? await freshTeam(id: teamId, timeoutMs: timeoutMs)) ?? nil else {
            return InvitePlan(toInvite: unique, alreadyIn: [], alreadyInvited: [])
        }
        var toInvite: [String] = [], alreadyIn: [String] = [], alreadyInvited: [String] = []
        for fid in unique {
            if team.isOwner(fid) || team.isMember(fid) {
                alreadyIn.append(fid)
            } else if team.isInvited(fid) {
                alreadyInvited.append(fid)
            } else {
                toInvite.append(fid)
            }
        }
        return InvitePlan(
            toInvite: toInvite, alreadyIn: alreadyIn, alreadyInvited: alreadyInvited
        )
    }

    /// Invite FIDs to a team we own.
    ///
    /// **An invitation is not a membership.** The invitee still has to
    /// carve their own `join`, quoting the consensus document — which is
    /// what makes belonging to a team a signed act by the member rather
    /// than something an owner can do to somebody.
    ///
    /// **The list is filtered first, and that is not tidiness.** The
    /// indexer silently skips the owner and existing members — but the
    /// transaction is still paid for, and it re-indexes the team anyway,
    /// bumping `lastTxId`/`lastTime`/`lastHeight` for a write that
    /// changed nothing. So a carve naming nobody new is refused here
    /// rather than broadcast; ``planTeamInvite(teamId:fids:timeoutMs:)``
    /// is the same answer without the carve, for a caller that wants to
    /// say so before the button is pressed.
    @discardableResult
    public func carveTeamInviteOnChain(
        teamId: String,
        fids: [String],
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let plan = await planTeamInvite(teamId: teamId, fids: fids, timeoutMs: timeoutMs)
        guard !plan.isEmpty else {
            throw Failure.underlying(TeamConsensusFailure.nobodyNewToInvite(
                alreadyIn: plan.alreadyIn, alreadyInvited: plan.alreadyInvited
            ))
        }
        return try await carveGroupOp(
            TeamFeip.envelope(opJson: try TeamFeip.inviteOp(tid: teamId, fids: plan.toInvite)),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
    }

    /// Dismiss members from a team we own.
    ///
    /// This ends their membership on the chain; it does **not** take
    /// back what they can read. Every key they hold still opens what it
    /// always did, so the key has to be rotated as well — the same
    /// bargain ``RoomService/removeMember(_:from:as:pubkeys:now:)``
    /// makes, except that here the two halves are separate acts.
    ///
    /// Any manager may dismiss, not only the owner, and nobody may
    /// dismiss the owner. Both are read from the chain first: the parser
    /// ignores a list naming nobody it can remove, after the fee.
    @discardableResult
    public func carveTeamDismissOnChain(
        teamId: String,
        fids: [String],
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let team = try await governedTeam(teamId, requireManager: true, timeoutMs: timeoutMs)
        let plan = TeamGovernance.dismiss(team, fids: fids)
        guard !plan.isEmpty else {
            throw Failure.underlying(TeamGovernanceFailure.nothingToChange(.dismiss, skipped: plan.skipped))
        }
        return try await carveGroupOp(
            TeamFeip.envelope(opJson: try TeamFeip.dismissOp(tid: teamId, fids: plan.effective)),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
    }

    // MARK: - team governance

    /// Hand a team to `transferee` — the port of Android's transfer in
    /// the owner menu.
    ///
    /// **Not a hand-over yet.** The carve only names who may take the
    /// team; nothing changes hands until they carve a `take over`, and
    /// until then the owner can withdraw the offer with
    /// ``carveTeamCancelTransferOnChain(teamId:feePerByte:timeoutMs:)``.
    ///
    /// The signer may be the owner **or the owner's master** (FEIP18
    /// rule 16), which is how a team survives its owner losing their
    /// prikey: the master transfers it to a FID it holds, and that FID
    /// takes it over. Anybody else is refused here, before the fee.
    @discardableResult
    public func carveTeamTransferOnChain(
        teamId: String,
        transferee: String,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let team = try await governedTeam(teamId, timeoutMs: timeoutMs)
        try await requireTransferAuthority(team, timeoutMs: timeoutMs)
        let fid = transferee.trimmingCharacters(in: .whitespacesAndNewlines)
        if let refusal = TeamGovernance.transferRefusal(team, to: fid) {
            throw Failure.underlying(refusal)
        }
        return try await carveGroupOp(
            TeamFeip.envelope(opJson: try TeamFeip.transferOp(tid: teamId, transferee: fid)),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
    }

    /// Withdraw a pending transfer. The protocol has no op for it: a
    /// transfer naming the owner is what clears `transferee`. Being a
    /// transfer, the owner's master may carve it too.
    @discardableResult
    public func carveTeamCancelTransferOnChain(
        teamId: String,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let team = try await governedTeam(teamId, timeoutMs: timeoutMs)
        try await requireTransferAuthority(team, timeoutMs: timeoutMs)
        guard let owner = TeamGovernance.cancelTransferee(of: team),
              !(team.transferee ?? "").isEmpty
        else { throw Failure.underlying(TeamGovernanceFailure.noTransferPending(teamId: teamId)) }
        return try await carveGroupOp(
            TeamFeip.envelope(opJson: try TeamFeip.transferOp(tid: teamId, transferee: owner)),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
    }

    /// Whether this identity may hand `team` over, and why — reading the
    /// owner's FID record for its master only when the signer is not the
    /// owner. Nil when it may not.
    public func teamTransferAuthority(
        _ team: Team, timeoutMs: Int = 10_000
    ) async throws -> TeamGovernance.TransferAuthority? {
        if team.isOwner(liveFid) { return .owner }
        guard let owner = team.owner, !owner.isEmpty else { return nil }
        let record = try await directory.freer(byId: owner, timeoutMs: timeoutMs)
        return TeamGovernance.transferAuthority(team, signer: liveFid, ownerMaster: record?.master)
    }

    private func requireTransferAuthority(_ team: Team, timeoutMs: Int) async throws {
        guard try await teamTransferAuthority(team, timeoutMs: timeoutMs) != nil else {
            throw Failure.underlying(TeamGovernanceFailure.notTheOwnerOrMaster(teamId: team.id ?? ""))
        }
    }

    /// Active teams owned by this identity's servants — every FID whose
    /// chain record names the live FID as its master. These are the teams
    /// the live FID may hand over on a servant's behalf.
    ///
    /// The servants are found on the chain, not in the local servant
    /// list: that list is bookkeeping the user may never have filled in,
    /// and the chain's `master` field is what the parser checks.
    public func servantTeams(timeoutMs: Int = 15_000) async throws -> [Team] {
        var servants: [String] = []
        var after: [String]? = nil
        for _ in 0..<10 {
            let page = try await directory.myServants(of: liveFid, after: after, size: 50, timeoutMs: timeoutMs)
            servants += page.freers.compactMap(\.id).filter { $0 != liveFid }
            guard page.freers.count == 50, let next = page.last, !next.isEmpty else { break }
            after = next
        }
        var seen: Set<String> = []
        var teams: [Team] = []
        for servant in Set(servants).sorted() {
            for team in try await groups.fetchTeamsOwned(by: servant, timeoutMs: timeoutMs)
            where team.isActive && team.isOwner(servant) {
                guard let id = team.id, seen.insert(id).inserted else { continue }
                teams.append(team)
            }
        }
        return teams.sorted { ($0.displayName ?? "").localizedCaseInsensitiveCompare($1.displayName ?? "") == .orderedAscending }
    }

    /// Take over a team offered to this identity.
    ///
    /// The taker becomes owner, member and **sole manager** — the parser
    /// replaces `managers` outright, so the previous owner's appointees
    /// lose their role with the hand-over. The confirm sentence agrees
    /// to the team consensus, and the id quoted is the one the chain
    /// holds now, read here rather than taken from the offer.
    @discardableResult
    public func carveTeamTakeOverOnChain(
        teamId: String,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        guard let team = try await freshTeam(id: teamId, timeoutMs: timeoutMs) else {
            throw Failure.underlying(TeamGovernanceFailure.noSuchTeam(teamId))
        }
        if let refusal = TeamGovernance.takeOverRefusal(team, fid: liveFid) {
            throw Failure.underlying(refusal)
        }
        let consensus = team.consensusId.flatMap { $0.isEmpty ? nil : $0 }
        return try await carveGroupOp(
            TeamFeip.envelope(opJson: try TeamFeip.takeOverOp(tid: teamId, consensusId: consensus)),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
    }

    /// Disband teams this identity owns.
    ///
    /// **One team the signer does not own sinks the whole carve** — the
    /// parser checks ownership of every listed team before writing any —
    /// so each is read first and a stranger's is refused. A team already
    /// disbanded is dropped from the list, and a list with nothing left
    /// active is refused, since the parser would reject it too.
    ///
    /// Keys are kept: disbanding ends the conversation, it does not burn
    /// the transcript.
    @discardableResult
    public func carveTeamDisbandOnChain(
        teamIds: [String],
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        var live: [String] = []
        for id in teamIds where !id.isEmpty {
            guard let team = try await freshTeam(id: id, timeoutMs: timeoutMs) else { continue }
            guard team.isOwner(liveFid) else {
                throw Failure.underlying(TeamGovernanceFailure.notTheOwner(teamId: id))
            }
            if team.isActive { live.append(id) }
            refreshCachedTeam(team)
        }
        guard let first = teamIds.first else {
            throw Failure.underlying(TeamGovernanceFailure.noSuchTeam(""))
        }
        guard !live.isEmpty else {
            throw Failure.underlying(TeamGovernanceFailure.disbanded(first))
        }
        return try await carveGroupOp(
            TeamFeip.envelope(opJson: try TeamFeip.disbandOp(tids: live)),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
    }

    /// Make members managers. Owner only; managers may invite, dismiss
    /// and withdraw invitations, and nothing else.
    @discardableResult
    public func carveTeamAppointOnChain(
        teamId: String, fids: [String], feePerByte: Int64 = 1, timeoutMs: Int = 10_000
    ) async throws -> String {
        let team = try await governedTeam(teamId, requireOwner: true, timeoutMs: timeoutMs)
        let plan = TeamGovernance.appoint(team, fids: fids)
        guard !plan.isEmpty else {
            throw Failure.underlying(TeamGovernanceFailure.nothingToChange(.appoint, skipped: plan.skipped))
        }
        return try await carveGroupOp(
            TeamFeip.envelope(opJson: try TeamFeip.appointOp(tid: teamId, fids: plan.effective)),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
    }

    /// Take the manager role back. Owner only, and never from the owner.
    @discardableResult
    public func carveTeamCancelAppointmentOnChain(
        teamId: String, fids: [String], feePerByte: Int64 = 1, timeoutMs: Int = 10_000
    ) async throws -> String {
        let team = try await governedTeam(teamId, requireOwner: true, timeoutMs: timeoutMs)
        let plan = TeamGovernance.cancelAppointment(team, fids: fids)
        guard !plan.isEmpty else {
            throw Failure.underlying(TeamGovernanceFailure.nothingToChange(.cancelAppointment, skipped: plan.skipped))
        }
        return try await carveGroupOp(
            TeamFeip.envelope(opJson: try TeamFeip.cancelAppointmentOp(tid: teamId, fids: plan.effective)),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
    }

    /// Withdraw invitations nobody has acted on yet. Any manager.
    @discardableResult
    public func carveTeamWithdrawInvitationOnChain(
        teamId: String, fids: [String], feePerByte: Int64 = 1, timeoutMs: Int = 10_000
    ) async throws -> String {
        let team = try await governedTeam(teamId, requireManager: true, timeoutMs: timeoutMs)
        let plan = TeamGovernance.withdrawInvitation(team, fids: fids)
        guard !plan.isEmpty else {
            throw Failure.underlying(TeamGovernanceFailure.nothingToChange(.withdrawInvitation, skipped: plan.skipped))
        }
        return try await carveGroupOp(
            TeamFeip.envelope(opJson: try TeamFeip.withdrawInvitationOp(tid: teamId, fids: plan.effective)),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
    }

    /// Read a team from the chain for an op that changes it, refusing the
    /// states every such op is rejected in.
    private func governedTeam(
        _ teamId: String,
        requireOwner: Bool = false,
        requireManager: Bool = false,
        timeoutMs: Int
    ) async throws -> Team {
        guard let team = try await freshTeam(id: teamId, timeoutMs: timeoutMs) else {
            throw Failure.underlying(TeamGovernanceFailure.noSuchTeam(teamId))
        }
        guard team.isActive else {
            throw Failure.underlying(TeamGovernanceFailure.disbanded(teamId))
        }
        if requireOwner, !team.isOwner(liveFid) {
            throw Failure.underlying(TeamGovernanceFailure.notTheOwner(teamId: teamId))
        }
        if requireManager, !TeamGovernance.canManage(team, liveFid) {
            throw Failure.underlying(TeamGovernanceFailure.notAManager(teamId: teamId))
        }
        refreshCachedTeam(team)
        return team
    }

    /// Replace a cached team with what the chain just said — **only if
    /// it is already cached**. The team store's highest height is the
    /// member sync's watermark, so writing a team this identity is not in
    /// could step it over a change that has not been synced.
    private func refreshCachedTeam(_ team: Team) {
        guard let id = team.id, ((try? teams.get(id: id)) ?? nil) != nil else { return }
        storeFreshTeam(team)
    }

    /// Write a team just read from the chain, **after** comparing it with
    /// the copy it replaces.
    ///
    /// The cached row is the only record of what changed: once it is
    /// overwritten, a member who left and the consensus id that was
    /// replaced are both gone from this device. ``GroupService/syncTeams``
    /// does this comparison on every sync. A fresh read written straight
    /// to the store skipped it, so an owner who invited or appointed
    /// someone after a removal never got the "rotate the key" prompt
    /// (FIMP4V3 §3.3), because the next sync found nothing to compare.
    /// Every chain read stored outside the sync comes through here.
    private func storeFreshTeam(_ team: Team) {
        guard let id = team.id, !id.isEmpty else { return }
        let cached = try? teams.get(id: id)
        _ = try? consensusSignatures.reconcile(team: team, cached: cached, as: liveFid)
        let version = (try? symkeys.currentVersion(for: id)) ?? 0
        _ = try? keyRotations.reconcile(
            team: team, cached: cached, as: liveFid, currentVersion: version
        )
        try? teams.upsert(team)
    }

    /// Tell people a team invited them, or is being handed to them.
    ///
    /// The `[TEAM_INVITE]` / `[TEAM_TRANSFER]` text Android sends and
    /// reads (see ``TeamNotice``), sealed to each recipient and queued
    /// **without a transcript row**: Android sends it silently, and a
    /// line of protocol in the chat with them is not something either of
    /// you said. Returns who could not be sealed to — a FID that has
    /// never published a public key has nowhere to receive it, and
    /// finds the invitation only by looking.
    public func queueTeamNotices(
        _ kind: TeamNotice.Kind,
        teamId: String,
        teamName: String?,
        to fids: [String],
        now: Date = Date()
    ) async throws -> (queued: [String], unreachable: [String]) {
        let privkey = try livePrikey()
        let notice = TeamNotice(kind: kind, teamId: teamId, teamName: teamName)
        var queued: [String] = [], unreachable: [String] = []
        for fid in Set(fids).sorted() where fid != liveFid {
            guard let pubkey = await resolvePubkey(of: fid) else {
                unreachable.append(fid)
                continue
            }
            var message = notice.message(from: liveFid, to: fid, now: now)
            try message.sealBody(privkey: privkey, recipientPubkey: pubkey)
            try outbox.enqueue(message, in: Conversation.id(type: .p2p, targetId: fid), now: now)
            queued.append(fid)
        }
        return (queued, unreachable)
    }

    /// Paces the team sync a refused key request may trigger. Held here
    /// because the courier is built per use and would forget.
    lazy var membershipRecheck = Cooldown(interval: 30)

    /// When ``refreshTeamAnswers(now:timeoutMs:)`` last reconciled, so
    /// bouncing between panes does not re-query the chain each time.
    private var lastTeamAnswerRefresh: Date?

    /// How long a reconcile stands before another is worth making. Long
    /// enough that moving between Overview and the chat pane costs one
    /// query, short enough that an invitation answered elsewhere stops
    /// being advertised within a minute.
    public static let teamAnswerRefreshInterval: TimeInterval = 60

    /// Bring both halves of ``awaitingAnswer(type:)`` for a team back in
    /// line with the chain.
    ///
    /// **Both are caches of chain state, and nothing used to refresh
    /// them but one button.** ``teamOffers`` was reconciled only by
    /// ``refreshTeamOffers()`` and ``consensusSignatures`` only by a team
    /// sync, and both were reached from the Team tab's Refresh and
    /// nowhere else — so a count shown on Overview could describe an
    /// invitation that had since been joined, withdrawn or disbanded,
    /// and went on describing it through every relaunch, because
    /// relaunching re-reads the same stale rows.
    ///
    /// Throttled rather than run on every call: the badge is read
    /// whenever a pane appears, and a chain query per appearance would
    /// be paid by the user in latency for a number that changes rarely.
    /// `force` is for the explicit Refresh, which must not be silently
    /// skipped because something else reconciled a moment ago.
    ///
    /// **Best effort.** A reconcile that cannot reach the chain leaves
    /// the cache exactly as it was: an unanswered invitation is not made
    /// to disappear by a flaky network.
    ///
    /// Returns the count now awaiting an answer.
    @discardableResult
    public func refreshTeamAnswers(
        force: Bool = false, now: Date = Date(), timeoutMs: Int = 15_000
    ) async -> Int {
        if !force, let last = lastTeamAnswerRefresh,
           now.timeIntervalSince(last) < Self.teamAnswerRefreshInterval {
            return awaitingAnswer(type: .team, now: now)
        }
        lastTeamAnswerRefresh = now

        // The membership sync is what clears a signature we already gave
        // — it refills `notAgreeMembers` from the chain, and
        // `ConsensusSignaturesStore.reconcile` drops the row when we are
        // no longer listed. Incremental: a team whose height has not
        // moved cannot have changed who owes it a signature.
        _ = try? await groups.syncTeams(
            fid: liveFid, into: teams, conversations: conversations,
            signatures: consensusSignatures,
            rotations: keyRotations, symkeys: symkeys, timeoutMs: timeoutMs
        )
        _ = try? await refreshTeamOffers(now: now, timeoutMs: timeoutMs)
        return awaitingAnswer(type: .team, now: now)
    }

    /// Ask the chain which teams are inviting this identity or being
    /// handed to it, and fold the answer into ``teamOffers``. Returns how
    /// many were new to this device.
    @discardableResult
    public func refreshTeamOffers(now: Date = Date(), timeoutMs: Int = 15_000) async throws -> Int {
        let fid = liveFid
        let found = try await groups.fetchTeamOffers(fid: fid, timeoutMs: timeoutMs)
        // Marked here rather than only in ``refreshTeamAnswers`` so the
        // paths that reconcile directly — the Team tab's Refresh, the
        // offers sheet — also count as freshness, and the next pane that
        // appears does not immediately re-ask the chain.
        lastTeamAnswerRefresh = now
        return try teamOffers.reconcile(
            invited: found.invited, transfers: found.transfers, for: fid, now: now
        )
    }

    /// One square, read from the chain rather than the cache.
    public func freshSquare(id: String, timeoutMs: Int = 10_000) async throws -> Square? {
        guard !id.isEmpty else { return nil }
        var square = try await groups.fetchByIds(
            Square.self, entity: "square", ids: [id], timeoutMs: timeoutMs
        )[id]
        if square?.id == nil || square?.id?.isEmpty == true { square?.id = id }
        return square
    }

    /// Join a square.
    ///
    /// **Read from the chain first.** The parser refuses a join from a
    /// signer who is already a member, and there is nothing to join for
    /// an id it does not hold — both after the fee. Android's square
    /// search marks the squares you are in and opens them instead; a
    /// typed id had no such check here.
    @discardableResult
    public func carveSquareJoinOnChain(
        squareId: String,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        guard let square = try await freshSquare(id: squareId, timeoutMs: timeoutMs) else {
            throw Failure.underlying(SquareJoinFailure.noSuchSquare(squareId))
        }
        if square.isMember(liveFid) {
            throw Failure.underlying(SquareJoinFailure.alreadyAMember(squareId))
        }
        return try await carveGroupOp(
            SquareFeip.envelope(opJson: try SquareFeip.joinOp(squareId: squareId)),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
    }

    @discardableResult
    public func carveSquareLeaveOnChain(
        squareIds: [String],
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        try await carveGroupOp(
            SquareFeip.envelope(opJson: try SquareFeip.leaveOp(squareIds: squareIds)),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
    }

    /// The paymentless carve every group op uses. Joining a group pays
    /// nobody — it is a statement about us, like publishing a notice fee
    /// — which is what separates it from a mail.
    private func carveGroupOp(
        _ feipJson: String,
        feePerByte: Int64,
        minimumCd: Int64 = 0,
        inputs: [Cash]? = nil,
        timeoutMs: Int
    ) async throws -> String {
        let priv = try livePrikey()
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: feipJson,
            feePerByte: feePerByte, minimumCd: minimumCd,
            inputs: inputs, timeoutMs: timeoutMs
        )
        return result.remoteTxid
    }

    /// Carve a `delete` op deactivating the given secret carves.
    @discardableResult
    public func carveSecretDeleteOnChain(
        carveIds: [String],
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let priv = try livePrikey()
        let feipJson = SecretFeip.envelope(
            opJson: try SecretFeip.deleteOp(secretIds: carveIds)
        )
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: feipJson,
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        return result.remoteTxid
    }

    // MARK: - proof carving (FEIP Proof, sn 14)

    /// Issue a proof — mint a signed public statement.
    ///
    /// **The proof's id is the carve's txid**, so nothing can know the
    /// id until the broadcast returns; a caller holding a draft passes
    /// its id as `draftId` and gets the promoted row back under the new
    /// key. Pays nobody: issuing is a statement, not a message.
    ///
    /// `issueTo` makes another FID the first owner — named in the op,
    /// since the protocol never reads outputs. Nil (or the live FID)
    /// keeps the proof with its issuer.
    ///
    /// Title and content go on chain **in the clear** — this is the one
    /// carve in the app with no cipher anywhere in it, and the reason
    /// the size guard in ``ProofFeip/issueCarve(title:content:cosigners:transferable:allSignsRequired:issueTo:)``
    /// runs before a single satoshi is committed.
    @discardableResult
    public func carveProofIssueOnChain(
        title: String,
        content: String,
        cosigners: [String] = [],
        transferable: Bool = false,
        allSignsRequired: Bool = false,
        issueTo: String? = nil,
        draftId: String? = nil,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> Proof {
        let priv = try livePrikey()
        let invited = cosigners.isEmpty ? nil : cosigners
        let firstOwner = (issueTo?.isEmpty ?? true) || issueTo == liveFid ? nil : issueTo
        // Throws before anything is broadcast when the text is too big
        // for an OP_RETURN.
        let feipJson = try ProofFeip.issueCarve(
            title: title, content: content,
            cosigners: invited,
            transferable: transferable,
            allSignsRequired: invited == nil ? nil : allSignsRequired,
            issueTo: firstOwner
        )
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: feipJson,
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        let txid = result.remoteTxid

        if let draftId, let promoted = try? proofs.promoteDraft(id: draftId, toTxid: txid) {
            return promoted
        }
        let now = Int64(Date().timeIntervalSince1970)
        var proof = Proof(
            id: txid,
            title: title,
            content: content,
            cosignersInvited: invited,
            transferable: transferable,
            destroyed: false,
            issuer: liveFid,
            owner: firstOwner ?? liveFid,
            birthTime: now,
            lastTxId: txid,
            lastTime: now,
            // Sentinel height so a just-broadcast carve sorts above
            // every confirmed row until a block gives it a real one.
            lastHeight: ProofsStore.unconfirmedHeight,
            // Broadcast, not confirmed — see ``Proof/onChain``.
            onChain: nil
        )
        proof.updatedAt = Date()
        try? proofs.upsert(proof)
        return proof
    }

    /// Countersign a proof you were invited to.
    ///
    /// The signature is the carve itself: the transaction is signed by
    /// the live FID's key, so the chain records *who* signed without the
    /// payload having to say. Which is also why this cannot be done from
    /// a watch-only identity — there is no key to sign the transaction
    /// with, and a countersignature nobody signed is not one.
    @discardableResult
    public func carveProofSignOnChain(
        proofId: String,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let priv = try livePrikey()
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: ProofFeip.envelope(opJson: try ProofFeip.signOp(proofId: proofId)),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        return result.remoteTxid
    }

    /// Hand a proof to `recipient`. Pays nobody: the new owner is the
    /// op's `transferTo`, not an output.
    @discardableResult
    public func carveProofTransferOnChain(
        proofId: String,
        to recipient: String,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let priv = try livePrikey()
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: ProofFeip.envelope(opJson: try ProofFeip.transferOp(proofId: proofId, transferTo: recipient)),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        return result.remoteTxid
    }

    /// Retire proofs you own, in one carve. Pays nobody.
    ///
    /// Destruction is not deletion: the record stays on the chain and
    /// stays readable, flagged `destroyed`. What ends is its force —
    /// which is the only thing a proof ever had.
    @discardableResult
    public func carveProofDestroyOnChain(
        proofIds: [String],
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let priv = try livePrikey()
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: ProofFeip.envelope(opJson: try ProofFeip.destroyOp(proofIds: proofIds)),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        return result.remoteTxid
    }

    // MARK: - publish carving (FEIP Text sn 21, Remark sn 22)

    /// Catalogue a text work on chain.
    ///
    /// **The body is not in this carve.** `did` points at it — see
    /// ``PublishBody``, which stores the bytes and hands back that
    /// pointer. Doing the upload first is deliberate: a publish that
    /// cannot reach a DISK should fail while it is still free, because
    /// a carve naming bytes nobody can fetch is a permanent dead link
    /// that cost a fee.
    ///
    /// **The record's id is this carve's txid** (rule 1 of FEIP21), so
    /// nothing can know the id until the broadcast returns; the
    /// ``TextRecord`` handed back carries it. Pays nobody.
    @discardableResult
    public func carveTextPublishOnChain(
        title: String,
        type: String? = nil,
        did: String? = nil,
        lang: String? = nil,
        authors: [String]? = nil,
        format: String? = nil,
        summary: String? = nil,
        locas: [String]? = nil,
        cover: String? = nil,
        draftId: String? = nil,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> TextRecord {
        let priv = try livePrikey()
        let list = (authors?.isEmpty ?? true) ? nil : authors
        let carvedLocas = await carveFormLocas(locas ?? publishBody.carvedLocas(did: did))
        // Throws before anything is broadcast when the metadata is too
        // big for an OP_RETURN.
        let feipJson = try TextFeip.publishCarve(
            title: title, type: type, did: did, lang: lang,
            authors: list, format: format, summary: summary,
            locas: carvedLocas, cover: cover
        )
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: feipJson,
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        let txid = result.remoteTxid

        if let draftId, var promoted = try? texts.promoteDraft(id: draftId, toTxid: txid) {
            // A draft never had locations; the upload just gave it some.
            promoted.locas = carvedLocas
            promoted.cover = cover
            try? texts.upsert(promoted)
            return promoted
        }
        let now = Int64(Date().timeIntervalSince1970)
        var record = TextRecord(
            id: txid,
            title: title,
            // The indexer assigns "1" to a first edition; this is what
            // it is about to say, not a claim of our own.
            ver: "1",
            did: did,
            authors: list,
            lang: lang,
            type: type,
            format: format,
            summary: summary,
            locas: carvedLocas,
            cover: cover,
            publisher: liveFid,
            birthTime: now,
            lastTxId: txid,
            lastTime: now,
            // Sentinel height so a just-broadcast carve sorts above
            // every confirmed row until a block gives it a real one.
            lastHeight: TextsStore.unconfirmedHeight,
            deleted: false,
            // Broadcast, not confirmed — see ``TextRecord/onChain``.
            onChain: nil
        )
        record.updatedAt = Date()
        try? texts.upsert(record)
        return record
    }

    /// Publish a new edition of a text work you published.
    ///
    /// **Every mutable field goes on the wire, whether or not it
    /// changed.** The reference parser assigns the op's fields onto the
    /// entity including the ones it did not carry, so an update that
    /// mentions only the title clears the summary, the language, the
    /// authors, the format and the `did`. Callers pass the record's
    /// current values for anything they are not changing; the pane's
    /// editor is pre-filled from the record for exactly this reason.
    ///
    /// The signer must be the publisher — the parser does **not** allow
    /// the FEIP6 master bypass on update, only on delete and recover.
    @discardableResult
    public func carveTextUpdateOnChain(
        textId: String,
        title: String,
        type: String? = nil,
        did: String? = nil,
        lang: String? = nil,
        authors: [String]? = nil,
        format: String? = nil,
        summary: String? = nil,
        locas: [String]? = nil,
        cover: String? = nil,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let priv = try livePrikey()
        let list = (authors?.isEmpty ?? true) ? nil : authors
        // An update replaces the entity's `locas`, so the current list is
        // resent — see ``PublishBody/carvedLocas(did:keeping:previousDid:)``.
        let existing = try? texts.get(id: textId)
        let carvedLocas = await carveFormLocas(locas ?? publishBody.carvedLocas(
            did: did, keeping: existing?.locas, previousDid: existing?.did))
        // nil keeps the record's cover, as an update must resend it; "" clears it.
        let carvedCover = cover.map { $0.isEmpty ? nil : $0 } ?? existing?.cover
        let feipJson = try TextFeip.updateCarve(
            textId: textId, title: title, type: type, did: did, lang: lang,
            authors: list, format: format, summary: summary,
            locas: carvedLocas, cover: carvedCover
        )
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: feipJson,
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        let txid = result.remoteTxid

        // Apply the edit to the cached row so the pane shows what was
        // just paid for. `onChain` is left alone: the *record* is still
        // as confirmed as it was, it is this edition that is pending.
        if var record = try? texts.get(id: textId) {
            record.title = title
            record.type = type
            record.did = did
            record.lang = lang
            record.authors = list
            record.format = format
            record.summary = summary
            record.locas = carvedLocas
            record.cover = carvedCover
            record.ver = String(record.edition + 1)
            record.lastTxId = txid
            record.lastHeight = TextsStore.unconfirmedHeight
            record.lastTime = Int64(Date().timeIntervalSince1970)
            try? texts.upsert(record)
        }
        return txid
    }

    /// Retire text records, in one carve. Pays nobody.
    ///
    /// The deletion is soft: the row stays on the chain and stays
    /// readable, flagged `deleted`, and ``carveTextRecoverOnChain(textIds:feePerByte:timeoutMs:)``
    /// puts it back. What ends is its place in a listing.
    @discardableResult
    public func carveTextDeleteOnChain(
        textIds: [String],
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        try await carveTextFlag(textIds: textIds, deleted: true, feePerByte: feePerByte, timeoutMs: timeoutMs)
    }

    /// Clear the deleted flag on text records.
    @discardableResult
    public func carveTextRecoverOnChain(
        textIds: [String],
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        try await carveTextFlag(textIds: textIds, deleted: false, feePerByte: feePerByte, timeoutMs: timeoutMs)
    }

    /// Delete and recover differ by one boolean at both ends — the op
    /// name and the flag it sets — so they share everything else.
    private func carveTextFlag(
        textIds: [String],
        deleted: Bool,
        feePerByte: Int64,
        timeoutMs: Int
    ) async throws -> String {
        let priv = try livePrikey()
        let opJson = deleted
            ? try TextFeip.deleteOp(textIds: textIds)
            : try TextFeip.recoverOp(textIds: textIds)
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: try TextFeip.sized(TextFeip.envelope(opJson: opJson)),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        let txid = result.remoteTxid
        for id in textIds {
            guard var record = try? texts.get(id: id) else { continue }
            record.deleted = deleted
            record.lastTxId = txid
            record.lastHeight = TextsStore.unconfirmedHeight
            record.lastTime = Int64(Date().timeIntervalSince1970)
            try? texts.upsert(record)
        }
        return txid
    }

    /// Anchor a remark to something already published.
    ///
    /// `onId` is the **target's record id** — its publish txid — which
    /// is this app's convention for the field; see ``Remark``. The
    /// remark's own body, if it has one, is at `did`, stored the same
    /// way a text's body is.
    ///
    /// The record kept here is stamped with the `rootId` and `depth` the
    /// indexer will give it — under the cached remark `onId` names, one
    /// level below it, or else at the top of `onId`'s own thread — so a
    /// broadcast reply shows in its thread before a block has seen it.
    /// `rootId` overrides the thread when the parent is not cached.
    @discardableResult
    public func carveRemarkPublishOnChain(
        title: String,
        onId: String,
        rootId: String? = nil,
        did: String? = nil,
        lang: String? = nil,
        authors: [String]? = nil,
        format: String? = nil,
        summary: String? = nil,
        locas: [String]? = nil,
        draftId: String? = nil,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> Remark {
        let priv = try livePrikey()
        let list = (authors?.isEmpty ?? true) ? nil : authors
        let carvedLocas = await carveFormLocas(locas ?? publishBody.carvedLocas(did: did))
        let feipJson = try RemarkFeip.publishCarve(
            title: title, onId: onId, did: did, lang: lang,
            authors: list, format: format, summary: summary,
            locas: carvedLocas
        )
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: feipJson,
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        let txid = result.remoteTxid

        let parent: Remark? = try? remarks.get(id: onId)
        let threadRoot = rootId ?? parent.map { $0.rootId ?? $0.id } ?? onId
        let level = parent.map { ($0.depth ?? 1) + 1 } ?? 1
        if let draftId, var promoted = try? remarks.promoteDraft(id: draftId, toTxid: txid) {
            // A draft never had locations; the upload just gave it some.
            promoted.locas = carvedLocas
            promoted.rootId = threadRoot
            promoted.depth = level
            try? remarks.upsert(promoted)
            return promoted
        }
        let now = Int64(Date().timeIntervalSince1970)
        var record = Remark(
            id: txid,
            title: title,
            ver: "1",
            did: did,
            onId: onId,
            rootId: threadRoot,
            depth: level,
            authors: list,
            lang: lang,
            format: format,
            summary: summary,
            locas: carvedLocas,
            publisher: liveFid,
            birthTime: now,
            lastTxId: txid,
            lastTime: now,
            lastHeight: RemarksStore.unconfirmedHeight,
            deleted: false,
            onChain: nil
        )
        record.updatedAt = Date()
        try? remarks.upsert(record)
        return record
    }

    /// Publish a new edition of a remark. Sends every mutable field,
    /// for the reason ``carveTextUpdateOnChain(textId:title:type:did:lang:authors:format:summary:feePerByte:timeoutMs:)``
    /// documents.
    @discardableResult
    public func carveRemarkUpdateOnChain(
        remarkId: String,
        title: String,
        did: String? = nil,
        lang: String? = nil,
        authors: [String]? = nil,
        format: String? = nil,
        summary: String? = nil,
        locas: [String]? = nil,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let priv = try livePrikey()
        let list = (authors?.isEmpty ?? true) ? nil : authors
        // An update replaces the entity's `locas`, so the current list is
        // resent — see ``PublishBody/carvedLocas(did:keeping:previousDid:)``.
        let existing = try? remarks.get(id: remarkId)
        let carvedLocas = await carveFormLocas(locas ?? publishBody.carvedLocas(
            did: did, keeping: existing?.locas, previousDid: existing?.did))
        let feipJson = try RemarkFeip.updateCarve(
            remarkId: remarkId, title: title, did: did,
            lang: lang, authors: list, format: format, summary: summary,
            locas: carvedLocas
        )
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: feipJson,
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        let txid = result.remoteTxid

        if var record = try? remarks.get(id: remarkId) {
            record.title = title
            record.did = did
            record.lang = lang
            record.authors = list
            record.format = format
            record.summary = summary
            record.locas = carvedLocas
            record.ver = String(record.edition + 1)
            record.lastTxId = txid
            record.lastHeight = RemarksStore.unconfirmedHeight
            record.lastTime = Int64(Date().timeIntervalSince1970)
            try? remarks.upsert(record)
        }
        return txid
    }

    @discardableResult
    public func carveRemarkDeleteOnChain(
        remarkIds: [String],
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        try await carveRemarkFlag(remarkIds: remarkIds, deleted: true, feePerByte: feePerByte, timeoutMs: timeoutMs)
    }

    @discardableResult
    public func carveRemarkRecoverOnChain(
        remarkIds: [String],
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        try await carveRemarkFlag(remarkIds: remarkIds, deleted: false, feePerByte: feePerByte, timeoutMs: timeoutMs)
    }

    private func carveRemarkFlag(
        remarkIds: [String],
        deleted: Bool,
        feePerByte: Int64,
        timeoutMs: Int
    ) async throws -> String {
        let priv = try livePrikey()
        let opJson = deleted
            ? try RemarkFeip.deleteOp(remarkIds: remarkIds)
            : try RemarkFeip.recoverOp(remarkIds: remarkIds)
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: try RemarkFeip.sized(RemarkFeip.envelope(opJson: opJson)),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        let txid = result.remoteTxid
        for id in remarkIds {
            guard var record = try? remarks.get(id: id) else { continue }
            record.deleted = deleted
            record.lastTxId = txid
            record.lastHeight = RemarksStore.unconfirmedHeight
            record.lastTime = Int64(Date().timeIntervalSince1970)
            try? remarks.upsert(record)
        }
        return txid
    }

    /// Catalogue an image, sound or video on chain.
    ///
    /// Identical to ``carveTextPublishOnChain(title:type:did:lang:authors:format:summary:draftId:feePerByte:timeoutMs:)``
    /// but for the media protocols' two differences: no `type`, and the
    /// subject field is named by ``MediaKind/subjectKey``. The bytes are
    /// not in the carve — `did` points at them, and
    /// ``PublishBody/storeFile(at:name:types:progress:)`` is what puts
    /// them on DISK and hands back that pointer.
    ///
    /// **One function for three protocols.** Image, Sound and Video
    /// differ in a serial number and a field spelling and nothing else;
    /// three copies of this would be three chances to carve the wrong
    /// `sn` — see ``MediaKind``.
    @discardableResult
    public func carveMediaPublishOnChain(
        kind: MediaKind,
        title: String,
        did: String? = nil,
        lang: String? = nil,
        authors: [String]? = nil,
        format: String? = nil,
        summary: String? = nil,
        locas: [String]? = nil,
        cover: String? = nil,
        draftId: String? = nil,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> MediaRecord {
        let priv = try livePrikey()
        let list = (authors?.isEmpty ?? true) ? nil : authors
        let carvedLocas = await carveFormLocas(locas ?? publishBody.carvedLocas(did: did))
        let feipJson = try MediaFeip.publishCarve(
            kind: kind, title: title, did: did, lang: lang,
            authors: list, format: format, summary: summary,
            locas: carvedLocas, cover: cover
        )
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: feipJson,
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        let txid = result.remoteTxid
        let store = media(kind)

        if let draftId, var promoted = try? store.promoteDraft(id: draftId, toTxid: txid) {
            // A draft never had locations; the upload just gave it some.
            promoted.locas = carvedLocas
            promoted.cover = cover
            try? store.upsert(promoted)
            return promoted
        }
        let now = Int64(Date().timeIntervalSince1970)
        var record = MediaRecord(
            id: txid,
            kind: kind,
            title: title,
            ver: "1",
            did: did,
            authors: list,
            lang: lang,
            format: format,
            summary: summary,
            locas: carvedLocas,
            cover: cover,
            publisher: liveFid,
            birthTime: now,
            lastTxId: txid,
            lastTime: now,
            lastHeight: MediaStore.unconfirmedHeight,
            deleted: false,
            onChain: nil
        )
        record.updatedAt = Date()
        try? store.upsert(record)
        return record
    }

    /// Publish a new edition of a media record. Sends every mutable
    /// field, for the reason ``carveTextUpdateOnChain(textId:title:type:did:lang:authors:format:summary:feePerByte:timeoutMs:)``
    /// documents.
    @discardableResult
    public func carveMediaUpdateOnChain(
        kind: MediaKind,
        mediaId: String,
        title: String,
        did: String? = nil,
        lang: String? = nil,
        authors: [String]? = nil,
        format: String? = nil,
        summary: String? = nil,
        locas: [String]? = nil,
        cover: String? = nil,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let priv = try livePrikey()
        let list = (authors?.isEmpty ?? true) ? nil : authors
        // An update replaces the entity's `locas`, so the current list is
        // resent — see ``PublishBody/carvedLocas(did:keeping:previousDid:)``.
        let existing = try? media(kind).get(id: mediaId)
        let carvedLocas = await carveFormLocas(locas ?? publishBody.carvedLocas(
            did: did, keeping: existing?.locas, previousDid: existing?.did))
        // nil keeps the record's cover, as an update must resend it; "" clears it.
        let carvedCover = cover.map { $0.isEmpty ? nil : $0 } ?? existing?.cover
        let feipJson = try MediaFeip.updateCarve(
            kind: kind, imageId: mediaId, title: title, did: did, lang: lang,
            authors: list, format: format, summary: summary,
            locas: carvedLocas, cover: carvedCover
        )
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: feipJson,
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        let txid = result.remoteTxid

        let store = media(kind)
        if var record = try? store.get(id: mediaId) {
            record.title = title
            record.did = did
            record.lang = lang
            record.authors = list
            record.format = format
            record.summary = summary
            record.locas = carvedLocas
            record.cover = carvedCover
            record.ver = String(record.edition + 1)
            record.lastTxId = txid
            record.lastHeight = MediaStore.unconfirmedHeight
            record.lastTime = Int64(Date().timeIntervalSince1970)
            try? store.upsert(record)
        }
        return txid
    }

    @discardableResult
    public func carveMediaDeleteOnChain(
        kind: MediaKind,
        mediaIds: [String],
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        try await carveMediaFlag(
            kind: kind, mediaIds: mediaIds, deleted: true,
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
    }

    @discardableResult
    public func carveMediaRecoverOnChain(
        kind: MediaKind,
        mediaIds: [String],
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        try await carveMediaFlag(
            kind: kind, mediaIds: mediaIds, deleted: false,
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
    }

    private func carveMediaFlag(
        kind: MediaKind,
        mediaIds: [String],
        deleted: Bool,
        feePerByte: Int64,
        timeoutMs: Int
    ) async throws -> String {
        let priv = try livePrikey()
        let opJson = deleted
            ? try MediaFeip.deleteOp(kind: kind, imageIds: mediaIds)
            : try MediaFeip.recoverOp(kind: kind, imageIds: mediaIds)
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: try MediaFeip.sized(MediaFeip.envelope(kind: kind, opJson: opJson)),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        let txid = result.remoteTxid
        let store = media(kind)
        for id in mediaIds {
            guard var record = try? store.get(id: id) else { continue }
            record.deleted = deleted
            record.lastTxId = txid
            record.lastHeight = MediaStore.unconfirmedHeight
            record.lastTime = Int64(Date().timeIntervalSince1970)
            try? store.upsert(record)
        }
        return txid
    }

    /// Carve a formal statement — FEIP8, and the one Publish protocol
    /// whose content goes **on the chain** rather than to DISK.
    ///
    /// **There is nothing to undo.** No update, no delete, no recover:
    /// the protocol has one operation and the record it writes is
    /// permanent. That is what the `confirm` phrase in the payload is
    /// for, and why the composer makes a person tick it by hand rather
    /// than filling it in for them —
    /// ``StatementFeip/confirmPhrase`` is compared byte for byte by the
    /// parser, so it is spelled once in the builder and never assembled
    /// at a call site.
    ///
    /// The size guard in ``StatementFeip/carve(title:content:)`` runs
    /// before a satoshi is committed, and it bites: an ordinary three
    /// paragraphs is over the OP_RETURN limit, because this text is
    /// carved in full and is neither compressed nor stored elsewhere.
    /// Pays nobody.
    @discardableResult
    public func carveStatementOnChain(
        title: String?,
        content: String?,
        draftId: String? = nil,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> Statement {
        let priv = try livePrikey()
        let feipJson = try StatementFeip.carve(title: title, content: content)
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: feipJson,
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        let txid = result.remoteTxid

        if let draftId, let promoted = try? statements.promoteDraft(id: draftId, toTxid: txid) {
            return promoted
        }
        var statement = Statement(
            id: txid,
            title: title,
            content: content,
            publisher: liveFid,
            birthTime: Int64(Date().timeIntervalSince1970),
            // Sentinel height so a just-broadcast carve sorts above
            // every confirmed row until a block gives it a real one.
            birthHeight: StatementsStore.unconfirmedHeight,
            // Broadcast, not confirmed — see ``Statement/onChain``.
            onChain: nil
        )
        statement.updatedAt = Date()
        try? statements.upsert(statement)
        return statement
    }

    // MARK: - token carving (FEIP Token, sn 20)

    /// Deploy a token — fix its rules and mint it into existence.
    ///
    /// **The token's id is this carve's txid**, so nothing can know the
    /// id until the broadcast returns; the ``Token`` handed back
    /// carries it. Pays nobody.
    ///
    /// **There is no draft.** Every other carve in the app can be
    /// composed and saved locally first, and a token cannot: a token
    /// with no id is not a token, and the id only exists once the carve
    /// is broadcast. Android says the same thing by way of a Save button
    /// that answers "tokens must be published on-chain" — this simply
    /// has no such button.
    ///
    /// The rules go on chain **in the clear** and can never be changed.
    /// The size guard in ``TokenFeip/deployCarve(name:desc:consensusId:capacity:decimal:transferable:closable:openIssue:maxAmtPerIssue:minCddPerIssue:maxIssuesPerAddr:logo:)``
    /// runs before a single satoshi is committed.
    @discardableResult
    public func carveTokenDeployOnChain(
        name: String,
        desc: String? = nil,
        consensusId: String? = nil,
        capacity: String? = nil,
        decimal: String? = nil,
        transferable: Bool = true,
        closable: Bool = true,
        openIssue: Bool = false,
        maxAmtPerIssue: String? = nil,
        minCddPerIssue: String? = nil,
        maxIssuesPerAddr: String? = nil,
        logo: String? = nil,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> Token {
        let priv = try livePrikey()
        // Throws before anything is broadcast when the rules do not fit
        // an OP_RETURN.
        let feipJson = try TokenFeip.deployCarve(
            name: name, desc: desc, consensusId: consensusId,
            capacity: capacity, decimal: decimal,
            transferable: transferable, closable: closable, openIssue: openIssue,
            maxAmtPerIssue: maxAmtPerIssue, minCddPerIssue: minCddPerIssue,
            maxIssuesPerAddr: maxIssuesPerAddr, logo: logo
        )
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: feipJson,
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        let txid = result.remoteTxid
        let now = Int64(Date().timeIntervalSince1970)
        func clean(_ s: String?) -> String? {
            guard let t = s?.trimmingCharacters(in: .whitespacesAndNewlines), !t.isEmpty else {
                return nil
            }
            return t
        }
        // Mirrors what the deploy carve actually said, including
        // dropping the three issue limits when openIssue is false —
        // otherwise the local row would claim rules the carve omitted
        // and the chain will never report.
        return Token(
            id: txid,
            name: name.trimmingCharacters(in: .whitespacesAndNewlines),
            desc: clean(desc),
            consensusId: clean(consensusId),
            capacity: clean(capacity),
            decimal: clean(decimal),
            transferable: transferable,
            closable: closable,
            openIssue: openIssue,
            maxAmtPerIssue: openIssue ? clean(maxAmtPerIssue) : nil,
            minCddPerIssue: openIssue ? clean(minCddPerIssue) : nil,
            maxIssuesPerAddr: openIssue ? clean(maxIssuesPerAddr) : nil,
            logo: clean(logo)?.lowercased(),
            closed: false,
            deployer: liveFid,
            circulating: 0,
            birthTime: now,
            lastTxId: txid,
            lastTime: now
        )
    }

    /// Issue supply of `tokenId` into the named FIDs' balances.
    ///
    /// `scale` is the token's ``Token/decimalPlaces``, and it is a
    /// parameter rather than something looked up here because the
    /// caller already holds the token — and because issuing against a
    /// scale guessed wrong is a carve the parser silently rejects after
    /// the fee is paid.
    ///
    /// Whether the live FID is *allowed* to issue is
    /// ``Token/canIssue(as:)``, checked by the form. The chain checks
    /// it too, but only after the miner fee is spent.
    @discardableResult
    public func carveTokenIssueOnChain(
        tokenId: String,
        issueTo: [TokenTransfer],
        scale: Int,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let priv = try livePrikey()
        let feipJson = try TokenFeip.issueCarve(
            tokenId: tokenId, issueTo: issueTo, scale: scale
        )
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: feipJson,
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        return result.remoteTxid
    }

    /// Move balance of `tokenId` from the live FID to the named FIDs.
    ///
    /// **The recipients are in the payload, not in a payment output.**
    /// A proof transfer addresses its recipient by paying them; a token
    /// transfer names them in the carve, so this pays nobody and costs
    /// only the miner fee. The corollary is that the chain will happily
    /// carve a transfer to a FID that has never existed — nothing
    /// bounces, the balance simply lands somewhere nobody holds a key
    /// for. That check belongs to the form.
    @discardableResult
    public func carveTokenTransferOnChain(
        tokenId: String,
        transferTo: [TokenTransfer],
        scale: Int,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let priv = try livePrikey()
        let feipJson = try TokenFeip.transferCarve(
            tokenId: tokenId, transferTo: transferTo, scale: scale
        )
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: feipJson,
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        return result.remoteTxid
    }

    /// Burn **the live FID's entire balance** of `tokenId`.
    ///
    /// There is no partial destroy: the op takes an id, not an amount.
    /// A holder wanting to burn part of a holding sends the rest
    /// somewhere first — which is why the confirmation for this needs
    /// to say the whole balance out loud.
    @discardableResult
    public func carveTokenDestroyOnChain(
        tokenId: String,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let priv = try livePrikey()
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: try TokenFeip.destroyCarve(tokenId: tokenId),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        return result.remoteTxid
    }

    /// Close tokens the live FID deployed, in one carve. Pays nobody.
    ///
    /// **Closing is not destroying, and it is not local hiding.** It
    /// retires the token for everybody and for good: no further issue,
    /// no further transfer, existing balances frozen where they sit.
    /// Only the deployer of a token deployed `closable` can do it, and
    /// nothing undoes it.
    @discardableResult
    public func carveTokenCloseOnChain(
        tokenIds: [String],
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let priv = try livePrikey()
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: try TokenFeip.closeCarve(tokenIds: tokenIds),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        return result.remoteTxid
    }

    // MARK: - protocol carving (FEIP FeipProtocol, sn 1)

    /// Publish a protocol — register a specification on chain.
    ///
    /// **The record's id is the carve's txid**, so nothing can know the
    /// id until the broadcast returns; a caller holding a draft passes
    /// its id as `draftId` and gets the promoted row back under the new
    /// key. Pays nobody: publishing is a registration, not a message.
    ///
    /// Everything goes on chain **in the clear**, which is why the size
    /// guard in ``ProtocolFeip/publishCarve(sn:name:type:ver:did:desc:lang:home:preDid:waiters:)``
    /// runs before a single satoshi is committed.
    ///
    /// The returned row is also written to the cached window
    /// (``ProtocolsStore/rememberBroadcast(_:)``) so the carve the user
    /// just paid for is visible before a block confirms it; the next
    /// refresh replaces it with the chain's copy.
    @discardableResult
    public func carveProtocolPublishOnChain(
        name: String,
        type: String? = nil,
        sn: String? = nil,
        ver: String? = nil,
        did: String? = nil,
        desc: String? = nil,
        lang: String? = nil,
        home: [String: String]? = nil,
        preDid: String? = nil,
        waiters: [String]? = nil,
        draftId: String? = nil,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> ProtocolSpec {
        let priv = try livePrikey()
        // Throws before anything is broadcast when the registration is
        // too big for an OP_RETURN.
        let feipJson = try ProtocolFeip.publishCarve(
            sn: sn, name: name, type: type, ver: ver, did: did,
            desc: desc, lang: lang, home: home, preDid: preDid, waiters: waiters
        )
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: feipJson,
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        let txid = result.remoteTxid

        if let draftId, let promoted = try? protocols.promoteDraft(id: draftId, toTxid: txid) {
            try? protocols.rememberBroadcast(promoted)
            return promoted
        }
        let now = Int64(Date().timeIntervalSince1970)
        func clean(_ s: String?) -> String? {
            guard let t = s?.trimmingCharacters(in: .whitespacesAndNewlines), !t.isEmpty else {
                return nil
            }
            return t
        }
        let servers = waiters?.filter { !$0.isEmpty }
        let invited = (servers?.isEmpty == false) ? servers : nil
        var spec = ProtocolSpec(
            id: txid,
            type: clean(type),
            sn: clean(sn),
            ver: clean(ver),
            did: clean(did),
            name: name.trimmingCharacters(in: .whitespacesAndNewlines),
            lang: clean(lang),
            desc: clean(desc),
            prePid: clean(preDid),
            home: (home?.isEmpty == false) ? home : nil,
            owner: liveFid,
            waiters: invited,
            birthTxId: txid,
            birthTime: now,
            lastTxId: txid,
            lastTime: now,
            // Sentinel height so a just-broadcast carve sorts above
            // every confirmed row until a block gives it a real one.
            lastHeight: ProtocolsStore.unconfirmedHeight,
            closed: false,
            // Broadcast, not confirmed — see ``ProtocolSpec/onChain``.
            onChain: nil
        )
        spec.updatedAt = Date()
        try? protocols.rememberBroadcast(spec)
        return spec
    }

    /// Amend a registration you own.
    ///
    /// **Every field is resent, not just the changed ones.** The op
    /// replaces the record's mutable half, so a field left out here is a
    /// field cleared on chain — which is why the edit form loads the
    /// current record and submits all of it.
    ///
    /// The id does not change: `update` names the record by `pid` and
    /// the chain keeps the original publish txid as its id. Only
    /// ``ProtocolSpec/lastTxId`` moves.
    @discardableResult
    public func carveProtocolUpdateOnChain(
        pid: String,
        name: String,
        type: String? = nil,
        sn: String? = nil,
        ver: String? = nil,
        did: String? = nil,
        desc: String? = nil,
        lang: String? = nil,
        home: [String: String]? = nil,
        preDid: String? = nil,
        waiters: [String]? = nil,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let priv = try livePrikey()
        let feipJson = try ProtocolFeip.updateCarve(
            pid: pid, sn: sn, name: name, type: type, ver: ver, did: did,
            desc: desc, lang: lang, home: home, preDid: preDid, waiters: waiters
        )
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: feipJson,
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        return result.remoteTxid
    }

    /// Take protocols you own out of force, in one carve. Pays nobody.
    ///
    /// Reversible — ``carveProtocolRecoverOnChain(pids:feePerByte:timeoutMs:)``
    /// puts them back. That is the whole difference between this and
    /// closing.
    @discardableResult
    public func carveProtocolStopOnChain(
        pids: [String],
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let priv = try livePrikey()
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: try ProtocolFeip.stopCarve(pids: pids),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        try? protocols.markLocally(ids: pids, active: false)
        return result.remoteTxid
    }

    /// Put stopped protocols back in force, in one carve. Pays nobody.
    ///
    /// **Does not undo a close.** A closed protocol is finished; the
    /// chain will accept this carve and change nothing, which is a miner
    /// fee for nothing — ``ProtocolSpec/canRecover(as:)`` is what keeps
    /// the button off.
    @discardableResult
    public func carveProtocolRecoverOnChain(
        pids: [String],
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let priv = try livePrikey()
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: try ProtocolFeip.recoverCarve(pids: pids),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        try? protocols.markLocally(ids: pids, active: true)
        return result.remoteTxid
    }

    /// Retire protocols you own, permanently, in one carve. Pays nobody.
    ///
    /// **Closing is not stopping and it is not hiding.** The record
    /// stays on the chain and stays readable, flagged closed, and
    /// nothing puts it back — there is no op that reopens a closed
    /// protocol. `closeStatement` is the reason, and it is the last
    /// thing the owner will ever be able to say about it.
    @discardableResult
    public func carveProtocolCloseOnChain(
        pids: [String],
        closeStatement: String? = nil,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let priv = try livePrikey()
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: try ProtocolFeip.closeCarve(pids: pids, closeStatement: closeStatement),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        try? protocols.markLocally(ids: pids, closed: true, closeStatement: closeStatement)
        return result.remoteTxid
    }

    // MARK: - code carving (FEIP Code, sn 2)

    /// Publish a code record — register an implementation on chain.
    ///
    /// **The record's id is the carve's txid**, so nothing can know the
    /// id until the broadcast returns; a caller holding a draft passes
    /// its id as `draftId` and gets the promoted row back under the new
    /// key. Pays nobody: publishing is a registration, not a message.
    ///
    /// Everything goes on chain **in the clear**, which is why the size
    /// guard in ``CodeFeip/publishCarve(name:ver:did:desc:langs:home:protocols:waiters:)``
    /// runs before a single satoshi is committed — and it bites sooner
    /// here than it does for a protocol, because every entry in
    /// `protocols` is a 64-character record id.
    ///
    /// The returned row is also written to the cached window
    /// (``CodesStore/rememberBroadcast(_:)``) so the carve the user just
    /// paid for is visible before a block confirms it; the next refresh
    /// replaces it with the chain's copy.
    @discardableResult
    public func carveCodePublishOnChain(
        name: String,
        ver: String? = nil,
        did: String? = nil,
        desc: String? = nil,
        langs: [String]? = nil,
        home: [String: String]? = nil,
        protocols: [String]? = nil,
        waiters: [String]? = nil,
        draftId: String? = nil,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> Code {
        let priv = try livePrikey()
        // Throws before anything is broadcast when the registration is
        // too big for an OP_RETURN.
        let feipJson = try CodeFeip.publishCarve(
            name: name, ver: ver, did: did, desc: desc,
            langs: langs, home: home, protocols: protocols, waiters: waiters
        )
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: feipJson,
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        let txid = result.remoteTxid

        if let draftId, let promoted = try? codes.promoteDraft(id: draftId, toTxid: txid) {
            try? codes.rememberBroadcast(promoted)
            return promoted
        }
        let now = Int64(Date().timeIntervalSince1970)
        func clean(_ s: String?) -> String? {
            guard let t = s?.trimmingCharacters(in: .whitespacesAndNewlines), !t.isEmpty else {
                return nil
            }
            return t
        }
        func cleanList(_ list: [String]?) -> [String]? {
            let kept = (list ?? [])
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
            return kept.isEmpty ? nil : kept
        }
        var code = Code(
            id: txid,
            name: name.trimmingCharacters(in: .whitespacesAndNewlines),
            ver: clean(ver),
            did: clean(did),
            desc: clean(desc),
            langs: cleanList(langs),
            home: (home?.isEmpty == false) ? home : nil,
            protocols: cleanList(protocols),
            waiters: cleanList(waiters),
            owner: liveFid,
            birthTime: now,
            lastTxId: txid,
            lastTime: now,
            // Sentinel height so a just-broadcast carve sorts above
            // every confirmed row until a block gives it a real one.
            lastHeight: CodesStore.unconfirmedHeight,
            closed: false,
            // Broadcast, not confirmed — see ``Code/onChain``.
            onChain: nil
        )
        code.updatedAt = Date()
        try? codes.rememberBroadcast(code)
        return code
    }

    /// Amend a code registration you own.
    ///
    /// **Every field is resent, not just the changed ones.** The op
    /// replaces the record's mutable half, so a field left out here is a
    /// field cleared on chain — which is why the edit form loads the
    /// current record and submits all of it.
    ///
    /// The id does not change: `update` names the record by `codeId` and
    /// the chain keeps the original publish txid as its id. Only
    /// ``Code/lastTxId`` moves.
    @discardableResult
    public func carveCodeUpdateOnChain(
        codeId: String,
        name: String,
        ver: String? = nil,
        did: String? = nil,
        desc: String? = nil,
        langs: [String]? = nil,
        home: [String: String]? = nil,
        protocols: [String]? = nil,
        waiters: [String]? = nil,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let priv = try livePrikey()
        let feipJson = try CodeFeip.updateCarve(
            codeId: codeId, name: name, ver: ver, did: did, desc: desc,
            langs: langs, home: home, protocols: protocols, waiters: waiters
        )
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: feipJson,
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        return result.remoteTxid
    }

    /// Take code records you own out of force, in one carve. Pays
    /// nobody.
    ///
    /// Reversible — ``carveCodeRecoverOnChain(codeIds:feePerByte:timeoutMs:)``
    /// puts them back. That is the whole difference between this and
    /// closing.
    @discardableResult
    public func carveCodeStopOnChain(
        codeIds: [String],
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let priv = try livePrikey()
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: try CodeFeip.stopCarve(codeIds: codeIds),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        try? codes.markLocally(ids: codeIds, active: false)
        return result.remoteTxid
    }

    /// Put stopped code records back in force, in one carve. Pays
    /// nobody.
    ///
    /// **Does not undo a close.** A closed record is finished; the chain
    /// will accept this carve and change nothing, which is a miner fee
    /// for nothing — ``Code/canRecover(as:)`` is what keeps the button
    /// off.
    @discardableResult
    public func carveCodeRecoverOnChain(
        codeIds: [String],
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let priv = try livePrikey()
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: try CodeFeip.recoverCarve(codeIds: codeIds),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        try? codes.markLocally(ids: codeIds, active: true)
        return result.remoteTxid
    }

    /// Retire code records you own, permanently, in one carve. Pays
    /// nobody.
    ///
    /// **Closing is not stopping and it is not hiding.** The record
    /// stays on the chain and stays readable, flagged closed, and
    /// nothing puts it back — there is no op that reopens a closed
    /// record. `closeStatement` is the reason, and it is the last thing
    /// the owner will ever be able to say about it.
    @discardableResult
    public func carveCodeCloseOnChain(
        codeIds: [String],
        closeStatement: String? = nil,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let priv = try livePrikey()
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: try CodeFeip.closeCarve(codeIds: codeIds, closeStatement: closeStatement),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        try? codes.markLocally(ids: codeIds, closed: true, closeStatement: closeStatement)
        return result.remoteTxid
    }

    // MARK: - service carving (FEIP Service, sn 5)

    /// Publish a service record — register a running instance on chain.
    ///
    /// **The record's SID is the carve's txid**, so nothing can know it
    /// until the broadcast returns; a caller holding a draft passes its
    /// id as `draftId` and gets the promoted row back under the new key.
    /// Pays nobody: publishing is a registration, not a message.
    ///
    /// Everything goes on chain **in the clear**, which is why the size
    /// guard in ``ServiceFeip/publishCarve(stdName:localNames:desc:type:components:ver:dealerPubkey:home:waiters:protocols:codes:services:pricing:)``
    /// runs before a single satoshi is committed. It bites soonest on
    /// this record of the four: a service can name five id lists, two
    /// maps and thirteen prices, and protocol and code ids are 64
    /// characters each.
    ///
    /// The returned row is also written to the cached window
    /// (``ServicesStore/rememberBroadcast(_:)``) so the carve the user
    /// just paid for is visible before a block confirms it; the next
    /// refresh replaces it with the chain's copy.
    @discardableResult
    public func carveServicePublishOnChain(
        stdName: String,
        localNames: [String: String]? = nil,
        desc: String? = nil,
        type: String? = nil,
        components: [String]? = nil,
        ver: String? = nil,
        dealerPubkey: String? = nil,
        home: [String: String]? = nil,
        waiters: [String]? = nil,
        protocols: [String]? = nil,
        codes: [String]? = nil,
        services serviceIds: [String]? = nil,
        pricing: ServiceFeip.Pricing = .init(),
        params: String? = nil,
        draftId: String? = nil,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> Service {
        let priv = try livePrikey()
        // Throws before anything is broadcast when the registration is
        // too big for an OP_RETURN, or params is not a JSON object.
        let feipJson = try ServiceFeip.publishCarve(
            stdName: stdName, localNames: localNames, desc: desc, type: type,
            components: components, ver: ver, dealerPubkey: dealerPubkey,
            home: home, waiters: waiters,
            protocols: protocols, codes: codes, services: serviceIds, pricing: pricing,
            params: params
        )
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: feipJson,
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        let txid = result.remoteTxid

        if let draftId, let promoted = try? services.promoteDraft(id: draftId, toTxid: txid) {
            try? services.rememberBroadcast(promoted)
            return promoted
        }
        let now = Int64(Date().timeIntervalSince1970)
        func clean(_ s: String?) -> String? {
            guard let t = s?.trimmingCharacters(in: .whitespacesAndNewlines), !t.isEmpty else {
                return nil
            }
            return t
        }
        func cleanList(_ list: [String]?) -> [String]? {
            let kept = (list ?? [])
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
            return kept.isEmpty ? nil : kept
        }
        var service = Service(
            stdName: stdName.trimmingCharacters(in: .whitespacesAndNewlines),
            localNames: (localNames?.isEmpty == false) ? localNames : nil,
            desc: clean(desc),
            type: clean(type),
            components: cleanList(components),
            ver: clean(ver),
            dealer: clean(dealerPubkey).flatMap(Service.dealerFid(ofPubkey:)),
            dealerPubkey: clean(dealerPubkey),
            home: (home?.isEmpty == false) ? home : nil,
            waiters: cleanList(waiters),
            protocols: cleanList(protocols),
            codes: cleanList(codes),
            services: cleanList(serviceIds),
            params: (try? ServiceFeip.parseParams(params)) == nil ? nil : clean(params),
            owner: liveFid,
            birthTime: now,
            lastTxId: txid,
            lastTime: now,
            // Sentinel height so a just-broadcast carve sorts above
            // every confirmed row until a block gives it a real one.
            lastHeight: ServicesStore.unconfirmedHeight,
            closed: false,
            // Broadcast, not confirmed — see ``Service/onChain``.
            onChain: nil,
            id: txid
        )
        service.applyPricing(pricing.pruned)
        service.updatedAt = Date()
        try? services.rememberBroadcast(service)
        return service
    }

    /// Amend a service registration you own.
    ///
    /// **Every field is resent, not just the changed ones.** The op
    /// replaces the record's mutable half, so a field left out here is a
    /// field cleared on chain — which on a service means the endpoint
    /// under `home` can be deleted by omission, and every client
    /// resolving that SID stops finding it. The edit form loads the
    /// current record and submits all of it.
    ///
    /// **That includes `params`.** A swap's whole configuration lives
    /// there; pass the record's ``Service/params`` back unless the user
    /// changed it.
    ///
    /// The SID does not change: `update` names the record by `sid` and
    /// the chain keeps the original publish txid as its id. Only
    /// ``Service/lastTxId`` moves.
    @discardableResult
    public func carveServiceUpdateOnChain(
        sid: String,
        stdName: String,
        localNames: [String: String]? = nil,
        desc: String? = nil,
        type: String? = nil,
        components: [String]? = nil,
        ver: String? = nil,
        dealerPubkey: String? = nil,
        home: [String: String]? = nil,
        waiters: [String]? = nil,
        protocols: [String]? = nil,
        codes: [String]? = nil,
        services serviceIds: [String]? = nil,
        pricing: ServiceFeip.Pricing = .init(),
        params: String? = nil,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let priv = try livePrikey()
        let feipJson = try ServiceFeip.updateCarve(
            sid: sid, stdName: stdName, localNames: localNames, desc: desc,
            type: type, components: components, ver: ver,
            dealerPubkey: dealerPubkey, home: home,
            waiters: waiters, protocols: protocols, codes: codes,
            services: serviceIds, pricing: pricing, params: params
        )
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: feipJson,
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        return result.remoteTxid
    }

    /// Take services you own out of force, in one carve. Pays nobody.
    ///
    /// Reversible — ``carveServiceRecoverOnChain(sids:feePerByte:timeoutMs:)``
    /// puts them back. That is the whole difference between this and
    /// closing.
    ///
    /// **A stopped service is still reachable.** `active` is what the
    /// registry says, not what the server does: stopping tells clients
    /// to stop routing here, and the daemon at the other end carries on
    /// answering until its operator turns it off.
    @discardableResult
    public func carveServiceStopOnChain(
        sids: [String],
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let priv = try livePrikey()
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: try ServiceFeip.stopCarve(sids: sids),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        try? services.markLocally(ids: sids, active: false)
        return result.remoteTxid
    }

    /// Put stopped services back in force, in one carve. Pays nobody.
    ///
    /// **Does not undo a close.** A closed record is finished; the chain
    /// will accept this carve and change nothing, which is a miner fee
    /// for nothing — ``Service/canRecover(as:)`` is what keeps the
    /// button off.
    @discardableResult
    public func carveServiceRecoverOnChain(
        sids: [String],
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let priv = try livePrikey()
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: try ServiceFeip.recoverCarve(sids: sids),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        try? services.markLocally(ids: sids, active: true)
        return result.remoteTxid
    }

    /// Retire services you own, permanently, in one carve. Pays nobody.
    ///
    /// **Closing is not stopping and it is not hiding.** The record
    /// stays on the chain and stays readable, flagged closed, and
    /// nothing puts it back. `closeStatement` is the reason, and it is
    /// the last thing the owner will ever be able to say about it —
    /// which on a service is where you point people at the replacement.
    @discardableResult
    public func carveServiceCloseOnChain(
        sids: [String],
        closeStatement: String? = nil,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let priv = try livePrikey()
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: try ServiceFeip.closeCarve(sids: sids, closeStatement: closeStatement),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        try? services.markLocally(ids: sids, closed: true, closeStatement: closeStatement)
        return result.remoteTxid
    }


    // MARK: - app carving (FEIP APP, sn 15)

    /// Publish an app record — register something a person can install.
    ///
    /// **The record's AID is the carve's txid**, so nothing can know it
    /// until the broadcast returns; a caller holding a draft passes its
    /// id as `draftId` and gets the promoted row back under the new key.
    /// Pays nobody: publishing is a registration, not a message.
    ///
    /// Everything goes on chain **in the clear**, which is why the size
    /// guard in ``AppFeip/publishCarve(stdName:localNames:types:desc:ver:home:downloads:waiters:protocols:codes:services:)``
    /// runs before a single satoshi is committed — and on this record
    /// the `downloads` list is what spends the budget, a URL and a
    /// 64-character digest per platform.
    ///
    /// The returned row is also written to the cached window
    /// (``AppsStore/rememberBroadcast(_:)``) so the carve the user just
    /// paid for is visible before a block confirms it; the next refresh
    /// replaces it with the chain's copy.
    @discardableResult
    public func carveAppPublishOnChain(
        stdName: String,
        localNames: [String: String]? = nil,
        types: [String]? = nil,
        desc: String? = nil,
        ver: String? = nil,
        home: [String: String]? = nil,
        downloads: [AppRecord.Download]? = nil,
        waiters: [String]? = nil,
        protocols: [String]? = nil,
        codes: [String]? = nil,
        services: [String]? = nil,
        draftId: String? = nil,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> AppRecord {
        let priv = try livePrikey()
        // Throws before anything is broadcast when the registration is
        // too big for an OP_RETURN.
        let feipJson = try AppFeip.publishCarve(
            stdName: stdName, localNames: localNames, types: types, desc: desc,
            ver: ver, home: home, downloads: downloads, waiters: waiters,
            protocols: protocols, codes: codes, services: services
        )
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: feipJson,
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        let txid = result.remoteTxid

        if let draftId, let promoted = try? apps.promoteDraft(id: draftId, toTxid: txid) {
            try? apps.rememberBroadcast(promoted)
            return promoted
        }
        let now = Int64(Date().timeIntervalSince1970)
        func clean(_ s: String?) -> String? {
            guard let t = s?.trimmingCharacters(in: .whitespacesAndNewlines), !t.isEmpty else {
                return nil
            }
            return t
        }
        func cleanList(_ list: [String]?) -> [String]? {
            let kept = (list ?? [])
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
            return kept.isEmpty ? nil : kept
        }
        let cleanDownloads: [AppRecord.Download]? = {
            let kept = (downloads ?? []).compactMap(\.pruned)
            return kept.isEmpty ? nil : kept
        }()
        var app = AppRecord(
            id: txid,
            stdName: stdName.trimmingCharacters(in: .whitespacesAndNewlines),
            localNames: (localNames?.isEmpty == false) ? localNames : nil,
            types: cleanList(types),
            desc: clean(desc),
            ver: clean(ver),
            home: (home?.isEmpty == false) ? home : nil,
            downloads: cleanDownloads,
            waiters: cleanList(waiters),
            protocols: cleanList(protocols),
            codes: cleanList(codes),
            services: cleanList(services),
            owner: liveFid,
            birthTime: now,
            lastTxId: txid,
            lastTime: now,
            // Sentinel height so a just-broadcast carve sorts above
            // every confirmed row until a block gives it a real one.
            lastHeight: AppsStore.unconfirmedHeight,
            closed: false,
            // Broadcast, not confirmed — see ``AppRecord/onChain``.
            onChain: nil
        )
        app.updatedAt = Date()
        try? apps.rememberBroadcast(app)
        return app
    }

    /// Amend an app registration you own.
    ///
    /// **Every field is resent, not just the changed ones.** The op
    /// replaces the record's mutable half, so a field left out here is a
    /// field cleared on chain — which is why the edit form loads the
    /// current record and submits all of it, `downloads` included.
    /// Android omits that list because it never had it, and so erases
    /// it on every update (**Android issue C23**).
    ///
    /// The AID does not change: `update` names the record by `aid` and
    /// the chain keeps the original publish txid as its id. Only
    /// ``AppRecord/lastTxId`` moves.
    @discardableResult
    public func carveAppUpdateOnChain(
        aid: String,
        stdName: String,
        localNames: [String: String]? = nil,
        types: [String]? = nil,
        desc: String? = nil,
        ver: String? = nil,
        home: [String: String]? = nil,
        downloads: [AppRecord.Download]? = nil,
        waiters: [String]? = nil,
        protocols: [String]? = nil,
        codes: [String]? = nil,
        services: [String]? = nil,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let priv = try livePrikey()
        let feipJson = try AppFeip.updateCarve(
            aid: aid, stdName: stdName, localNames: localNames, types: types,
            desc: desc, ver: ver, home: home, downloads: downloads,
            waiters: waiters, protocols: protocols, codes: codes, services: services
        )
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: feipJson,
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        return result.remoteTxid
    }

    /// Take app records you own out of force, in one carve. Pays nobody.
    ///
    /// Reversible — ``carveAppRecoverOnChain(aids:feePerByte:timeoutMs:)``
    /// puts them back. That is the whole difference between this and
    /// closing.
    ///
    /// **It does not unpublish anything already installed.** Stopping
    /// takes the registration out of force; copies people downloaded
    /// keep working, and the links under `downloads` keep resolving
    /// until whoever hosts them takes them down.
    @discardableResult
    public func carveAppStopOnChain(
        aids: [String],
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let priv = try livePrikey()
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: try AppFeip.stopCarve(aids: aids),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        try? apps.markLocally(ids: aids, active: false)
        return result.remoteTxid
    }

    /// Put stopped app records back in force, in one carve. Pays nobody.
    ///
    /// **Does not undo a close.** A closed record is finished; the chain
    /// will accept this carve and change nothing, which is a miner fee
    /// for nothing — ``AppRecord/canRecover(as:)`` is what keeps the
    /// button off.
    @discardableResult
    public func carveAppRecoverOnChain(
        aids: [String],
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let priv = try livePrikey()
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: try AppFeip.recoverCarve(aids: aids),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        try? apps.markLocally(ids: aids, active: true)
        return result.remoteTxid
    }

    /// Retire app records you own, permanently, in one carve. Pays
    /// nobody.
    ///
    /// **Closing is not stopping and it is not hiding.** The record
    /// stays on the chain and stays readable, flagged closed, and
    /// nothing puts it back. `closeStatement` is the reason, and it is
    /// the last thing the owner will ever be able to say about it —
    /// on an app, that is where you name the successor people should
    /// install instead.
    @discardableResult
    public func carveAppCloseOnChain(
        aids: [String],
        closeStatement: String? = nil,
        feePerByte: Int64 = 1,
        timeoutMs: Int = 10_000
    ) async throws -> String {
        let priv = try livePrikey()
        let result = try await wallet.carve(
            fromAddress: liveFid, privkey: priv,
            opReturn: try AppFeip.closeCarve(aids: aids, closeStatement: closeStatement),
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
        try? apps.markLocally(ids: aids, closed: true, closeStatement: closeStatement)
        return result.remoteTxid
    }

}

/// The one-approval grant of ``ActiveSession/carveTogether(then:note:_:)``.
final class PairedApprovalGate: @unchecked Sendable {
    final class Grant {
        let follower: String
        let note: String
        var approved = false
        var used = false
        init(follower: String, note: String) {
            self.follower = follower
            self.note = note
        }
    }

    private let lock = NSLock()
    private var grant: Grant?

    func open(follower: String, note: String) -> Grant {
        let g = Grant(follower: follower, note: note)
        lock.withLock { grant = g }
        return g
    }

    func close(_ g: Grant) {
        lock.withLock { if grant === g { grant = nil } }
    }

    func decide(_ preview: TxPreview, _ ask: TxApprover) async -> TxDecision {
        enum Step { case plain, first(Grant), follow }
        let step: Step = lock.withLock {
            guard let g = grant, !g.used else { return .plain }
            if !g.approved { return .first(g) }
            guard preview.payments.isEmpty, preview.feipName == g.follower else { return .plain }
            g.used = true
            return .follow
        }
        switch step {
        case .plain:
            return await ask(preview)
        case .follow:
            return .approve
        case .first(let g):
            var shown = preview
            shown.note = g.note
            let decision = await ask(shown)
            if decision == .approve { lock.withLock { g.approved = true } }
            return decision
        }
    }
}
