import Foundation
import FCStorage
import FCTransport

/// Which DOCK server each conversation lives on, and a connected client
/// for every one of them — the port of Android's `DockServiceRegistry`.
///
/// **Why this has to exist.** Every party in a chat declares its own
/// DOCK in its `home` map: a FID's in `freer.home`, a group's in
/// `team.home` / `square.home` / `room.home`. Those are *not* our DOCK
/// and mostly not each other's. A client that owned a single FAPI
/// connection could therefore only ever talk to the one server it was
/// configured with, which shows up as two failures that look unrelated:
///
///   - **Sending** works only into groups that happen to sit on our own
///     server, because a put aimed anywhere else depends on our DOCK
///     agreeing to forward — and forwarding is a paid, optional feature
///     a server may simply not offer.
///   - **Receiving** finds nothing at all beyond P2P, because a group's
///     messages are addressed to the group and rest on *the group's*
///     DOCK. Polling our own server for them asks the wrong machine.
///
/// So the unit of connection is the DOCK URL, not the app. This holds
/// one client per distinct URL, hands them out by URL, and knows which
/// recipient ids to ask each server for.
///
/// **What is registered.** Our own DOCK under our FID (where P2P
/// messages to us come to rest, whoever sent them), and every group we
/// belong to under its own id. Partners are deliberately *not*
/// registered: a P2P message always ends up in the recipient's DOCK, by
/// direct put or by forward, so polling a partner's server would only
/// ever find messages we sent ourselves.
public actor DockRegistry {

    /// Opens a connected client to one DOCK URL. Supplied by the app
    /// shell, which is the only layer holding the private key a FUDP
    /// handshake needs. Called again on every recovery, so it must be
    /// safe to invoke repeatedly.
    public typealias Connect = @Sendable (String) async throws -> any FapiCalling

    /// How long a DOCK that refused to connect is left alone. A server
    /// that is down stays down for longer than a poll interval, and
    /// hammering it would stall every *other* DOCK's fetch behind it.
    public static let retryCooldown: TimeInterval = 60

    public enum EntityType: String, Sendable, Codable {
        /// Our own DOCK, holding P2P messages addressed to us.
        case ownFid
        case team, square, room
    }

    /// One entity and the DOCK its messages rest on.
    public struct Entry: Sendable, Equatable {
        public let entityId: String
        public let entityType: EntityType
        /// Normalised — see ``FudpUrl``.
        public let dockUrl: String
        /// What to ask this DOCK for: our FID for ``EntityType/ownFid``,
        /// the group's id otherwise.
        public let recipientId: String
    }

    /// One server, and everything to ask it for in a single fetch.
    public struct Target: Sendable, Equatable {
        public let dockUrl: String
        public let recipientIds: [String]
        /// The groups among them, each as "type:id": this DOCK is their own.
        public let groups: Set<String>

        public func serves(_ type: ImType?, _ id: String?) -> Bool {
            guard let id, let type = type.flatMap(DockRegistry.entityType(of:)) else { return false }
            return groups.contains("\(type.rawValue):\(id)")
        }
    }

    /// An entity whose `home` the registry should resolve.
    public struct GroupRef: Sendable, Equatable {
        public let id: String
        public let type: EntityType
        public let home: [String: String]?

        public init(id: String, type: EntityType, home: [String: String]?) {
            self.id = id
            self.type = type
            self.home = home
        }
    }

    public static let cursorNamespace = "im.dock.cursors.v1"

    private let resolver: HomeServiceResolver
    private let kv: EncryptedKVStore

    private var entries: [String: Entry] = [:]
    private var clients: [String: any FapiCalling] = [:]
    /// When each URL last refused to connect. Presence means "cooling
    /// down"; absence means "try it".
    private var failedAt: [String: Date] = [:]

    private var connect: Connect?
    private var ownClient: (any FapiCalling)?
    /// Normalised URL of the server ``ownClient`` is pointed at: our BASE.
    /// Our own mail is there only when our `home` names no other DOCK; see
    /// ``inboxDockUrl``.
    public private(set) var ownDockUrl: String?

    /// The `home` the last ``refresh(ownFid:ownHome:groups:)`` was given.
    private var ownHome: [String: String]?

    /// The DOCK our own messages wait at: the one our `home` names, which is
    /// where everybody puts them, or BASE while there is none to be found.
    public var inboxDockUrl: String? {
        ownFid.flatMap { entry(type: .ownFid, id: $0)?.dockUrl } ?? ownDockUrl
    }

    /// The DOCK value of our `home` that the map was built from.
    public var ownHomeDock: String? { ownHome?[ServiceName.dock] }

    /// By DOCK URL: who its cursor has been moved for.
    public static let recipientsNamespace = "im.dock.recipients.v1"
    private var collectedFor: [String: [String]] = [:]
    /// By DOCK URL: who is to be fetched for from the start once more.
    private var askAgain: [String: Set<String>] = [:]

    /// The FID whose mailbox this registry polls — always the session's
    /// **main**, never whatever sub-identity happens to be live. The
    /// connection under it is handshaked with the main's key, so the
    /// main's DOCK is the only one it can reach; see
    /// ``ActiveSession/refreshDockRegistry()``.
    private var ownFid: String?
    private var cursors: [String: [String]] = [:]
    private var cursorsLoadedFor: String?

    public init(resolver: HomeServiceResolver, kv: EncryptedKVStore) {
        self.resolver = resolver
        self.kv = kv
    }

    // MARK: - wiring

    /// Point the registry at our own DOCK and give it a way to open
    /// others. Called by the app shell whenever the FAPI settings
    /// change, so the previous per-DOCK clients — bound to a transport
    /// that may no longer be valid — are dropped.
    public func configure(
        ownDockUrl: String?,
        ownClient: (any FapiCalling)?,
        connect: Connect?
    ) {
        let normalized = FudpUrl.normalize(ownDockUrl)
        self.ownDockUrl = normalized
        self.ownClient = ownClient
        self.connect = connect
        clients.removeAll()
        failedAt.removeAll()
        // A new connection: every DOCK's first answer is awaited again.
        lastCollect.removeAll()
        // A different server set owes nothing the old one asked for.
        unpaid.removeAll()
        if let normalized, let ownClient {
            clients[normalized] = ownClient
        }
    }

    /// Drop every cached client without forgetting who lives where. For
    /// wake-from-sleep and network changes, where the sockets are dead
    /// but the registrations are still true.
    public func invalidateAllClients() {
        clients.removeAll()
        failedAt.removeAll()
        if let ownDockUrl, let ownClient {
            clients[ownDockUrl] = ownClient
        }
    }

    // MARK: - registration

    /// Re-derive the whole map: our own DOCK, plus one entry per group.
    ///
    /// Rebuilt wholesale rather than patched, because a group that has
    /// *moved* its DOCK and a group we have *left* both have to
    /// disappear from the old server's recipient list, and a patch that
    /// only adds would keep polling it forever.
    ///
    /// **Fast on purpose, because nothing is collected until it is done.**
    /// The groups come from local stores, and their DOCK addresses from
    /// the ones learned in earlier launches (``addressNamespace``), so a
    /// relaunch builds the whole map without a round trip. Only a SID not
    /// seen before is looked up, all of them in one `base.getByIds`.
    /// Remembered addresses are re-checked afterwards, off the critical
    /// path, by ``recheckAddresses()``.
    ///
    /// Building the full map before the first pass, rather than starting
    /// on our own DOCK alone, is what keeps groups on our own server from
    /// losing messages: the cursor is one per DOCK, so a pass that asked
    /// only for our FID would walk it past their items for good.
    public func refresh(ownFid: String, ownHome: [String: String]? = nil, groups: [GroupRef]) async {
        loadCursorsIfNeeded(for: ownFid)
        self.ownFid = ownFid
        self.ownHome = ownHome
        lastGroups = groups

        // Every group's DOCK home value, resolved in one batch: remembered
        // SIDs are answered from the cache, the rest in a single lookup.
        await resolver.seed(urlsBySid: rememberedAddresses())
        var dockValues: [String: String] = [:]
        for group in groups {
            if let value = group.home?[ServiceName.dock], !value.isEmpty {
                dockValues["\(group.type.rawValue):\(group.id)"] = value
            }
        }
        let ownKey = "\(EntityType.ownFid.rawValue):\(ownFid)"
        if let value = ownHome?[ServiceName.dock], !value.isEmpty { dockValues[ownKey] = value }
        let resolvedByKey = await resolver.resolveBatch(dockValues)
        await rememberAddresses(of: Array(dockValues.values))

        var rebuilt: [String: Entry] = [:]
        let homeDock = resolvedByKey[ownKey].flatMap { FudpUrl.normalize($0) }
        if homeDock == nil, dockValues[ownKey] != nil {
            SystemLog.shared.warning(
                SystemSource.dock, "Your home's DOCK could not be found; reading messages at BASE instead",
                detail: dockValues[ownKey]
            )
        }
        if let inbox = homeDock ?? ownDockUrl {
            rebuilt[ownKey] = Entry(
                entityId: ownFid,
                entityType: .ownFid,
                dockUrl: inbox,
                recipientId: ownFid
            )
        }
        for group in groups {
            guard let resolved = resolvedByKey["\(group.type.rawValue):\(group.id)"],
                  let url = FudpUrl.normalize(resolved)
            else {
                // A group missing from the registry is a conversation
                // that silently receives nothing, so it is worth saying
                // out loud even though it is not an error here.
                SystemLog.shared.warning(
                    SystemSource.dock,
                    "No usable DOCK for \(group.type.rawValue) \(group.id.middleElided())",
                    detail: group.home.map { "home: \($0)" }
                        ?? "This group publishes no home map, so its messages cannot be collected."
                )
                continue
            }
            rebuilt["\(group.type.rawValue):\(group.id)"] = Entry(
                entityId: group.id,
                entityType: group.type,
                dockUrl: url,
                recipientId: group.id
            )
        }
        entries = rebuilt
    }

    /// Whether the map was built from exactly these.
    public func isBuilt(from groups: [GroupRef], ownHome: [String: String]?) -> Bool {
        lastGroups == groups && self.ownHome == ownHome
    }

    // MARK: - health, for the home tiles

    /// What a tile served by some DOCKs should say about them.
    public enum Health: Sendable, Equatable {
        /// Waiting for the first answer since the connection was made.
        case loading
        case ok
        /// Some of the tile's DOCKs failed, the others answered.
        case partial
        case failed
    }

    /// Each DOCK's last collect since ``configure(ownDockUrl:ownClient:connect:)``:
    /// whether it got through, and why not. Absent until the first one ends.
    private var lastCollect: [String: (ok: Bool, reason: String?)] = [:]

    /// Record how a collect from `dockUrl` ended.
    public func recordCollect(_ dockUrl: String, ok: Bool, reason: String? = nil) {
        guard let url = FudpUrl.normalize(dockUrl) else { return }
        lastCollect[url] = (ok, ok ? nil : reason)
    }

    /// A retry the user asked for: show these DOCKs as waiting until they answer.
    public func markRetrying(_ dockUrls: [String]) {
        for url in dockUrls.compactMap(FudpUrl.normalize) { lastCollect[url] = nil }
    }

    /// The DOCKs a tile of this kind depends on: our own for P2P, every
    /// registered DOCK of that group type otherwise.
    public func dockUrls(for type: ImType) -> [String] {
        if type == .p2p { return inboxDockUrl.map { [$0] } ?? [] }
        guard let entityType = Self.entityType(of: type) else { return [] }
        return Array(Set(entries.values.filter { $0.entityType == entityType }.map(\.dockUrl))).sorted()
    }

    /// Nil when there is no DOCK behind such a tile, so nothing to show.
    public func health(for type: ImType) -> Health? {
        let urls = dockUrls(for: type)
        guard !urls.isEmpty else { return nil }
        var failed = 0
        for url in urls {
            guard let last = lastCollect[url] else { return .loading }
            if !last.ok { failed += 1 }
        }
        if failed == 0 { return .ok }
        return failed == urls.count ? .failed : .partial
    }

    /// "url: reason" for each failing DOCK behind a tile of this kind.
    public func failureReasons(for type: ImType) -> [String] {
        dockUrls(for: type).compactMap { url in
            guard let last = lastCollect[url], !last.ok else { return nil }
            return last.reason.map { "\(url): \($0)" } ?? url
        }
    }

    /// The failing DOCKs behind a tile of this kind.
    public func failingDocks(for type: ImType) -> [String] {
        dockUrls(for: type).filter { lastCollect[$0]?.ok == false }
    }

    // MARK: - remembered addresses

    /// Where the DOCK addresses that group SIDs resolved to are kept
    /// between launches. A service record is a chain fact, the same for
    /// every identity, so there is one map for all of them.
    public static let addressNamespace = "im.dock.sidUrls.v1"
    private static let addressKey = "all"

    /// The groups of the last ``refresh(ownFid:groups:)``, for a re-check
    /// that finds an address has moved to rebuild from.
    private var lastGroups: [GroupRef] = []

    private func rememberedAddresses() -> [String: String] {
        (try? kv.get([String: String].self, namespace: Self.addressNamespace, key: Self.addressKey)) ?? [:]
    }

    /// Save what these home values' SIDs resolve to now.
    private func rememberAddresses(of homeValues: [String]) async {
        var saved = rememberedAddresses()
        var changed = false
        for value in homeValues {
            guard let sid = HomeServiceResolver.extractSid(value),
                  let url = await resolver.cachedUrl(sid: sid),
                  saved[sid] != url
            else { continue }
            saved[sid] = url
            changed = true
        }
        if changed {
            try? kv.put(saved, namespace: Self.addressNamespace, key: Self.addressKey)
        }
    }

    /// Ask the chain again where every current group's DOCK is, in one
    /// round trip, and rebuild the map if any has moved. Returns whether
    /// it did, so the caller can collect at once from the new address.
    ///
    /// The remembered addresses let a relaunch start collecting before
    /// asking; this is the asking, once collecting is under way.
    public func recheckAddresses() async -> Bool {
        guard let ownFid else { return false }
        let sids = Array(Set((lastGroups.map(\.home) + [ownHome]).compactMap {
            HomeServiceResolver.extractSid($0?[ServiceName.dock])
        }))
        guard !sids.isEmpty, let fresh = await resolver.refetch(sids: sids) else { return false }
        var saved = rememberedAddresses()
        var moved: [String] = []
        // Moved, gone, or found only now (a lookup that failed at refresh).
        for sid in sids where saved[sid] != fresh[sid] {
            moved.append(sid)
            saved[sid] = fresh[sid]
        }
        try? kv.put(saved, namespace: Self.addressNamespace, key: Self.addressKey)
        guard !moved.isEmpty else { return false }
        SystemLog.shared.info(
            SystemSource.dock,
            "\(moved.count) group DOCK address(es) changed on the chain",
            detail: moved.map { $0.middleElided() }.joined(separator: ", ")
        )
        await refresh(ownFid: ownFid, ownHome: ownHome, groups: lastGroups)
        return true
    }

    /// Every server to poll, with everything to ask each one for.
    ///
    /// Recipient ids are deduplicated per server: a group hosted on our
    /// own DOCK shares one fetch with our P2P inbox rather than opening
    /// a second round trip to the same machine.
    public func fetchTargets() -> [Target] {
        var byUrl: [String: [String]] = [:]
        for entry in entries.values {
            var ids = byUrl[entry.dockUrl] ?? []
            if !ids.contains(entry.recipientId) { ids.append(entry.recipientId) }
            byUrl[entry.dockUrl] = ids
        }
        // Our own DOCK first: it holds our P2P inbox, calls and
        // invitations, and the walk is one server after another, so a
        // group DOCK that is slow to answer must not keep it waiting.
        let own = inboxDockUrl
        return byUrl
            .map { url, ids in
                Target(dockUrl: url, recipientIds: ids.sorted(),
                       groups: Set(entries.filter { $0.value.dockUrl == url && $0.value.entityType != .ownFid }.keys))
            }
            .sorted {
                let firstIsOwn = $0.dockUrl == own, secondIsOwn = $1.dockUrl == own
                if firstIsOwn != secondIsOwn { return firstIsOwn }
                return $0.dockUrl < $1.dockUrl
            }
    }

    public func entry(type: EntityType, id: String) -> Entry? {
        entries["\(type.rawValue):\(id)"]
    }

    /// Where one conversation's incoming messages come to rest — what
    /// ``DockFetchScheduler`` puts on its fast lane while that
    /// conversation is open.
    ///
    /// A P2P thread answers with **our own** DOCK, not the partner's:
    /// their messages to us are put into our server, so theirs is where
    /// our *outgoing* mail lands and holds nothing for us to collect.
    public func dockUrl(forTarget targetId: String, type: ImType) -> String? {
        switch type {
        case .p2p: return inboxDockUrl
        case .team: return entry(type: .team, id: targetId)?.dockUrl
        case .square: return entry(type: .square, id: targetId)?.dockUrl
        case .room: return entry(type: .room, id: targetId)?.dockUrl
        }
    }

    public var registrationCount: Int { entries.count }

    // MARK: - clients

    /// Whether a URL names the server our own client is already
    /// connected to.
    public func isOwnDock(_ dockUrl: String?) -> Bool {
        FudpUrl.sameEndpoint(dockUrl, ownDockUrl)
    }

    /// A connected client for `dockUrl`, opening one if we do not have
    /// it yet.
    ///
    /// Returns nil when the URL is unusable, when there is no way to
    /// open clients, or when this DOCK refused recently enough to still
    /// be cooling down — all three being "not now", not "never". The
    /// caller falls through to its next route, which is the same thing
    /// it does for a peer that is merely unreachable.
    public func client(for dockUrl: String, now: Date = Date()) async -> (any FapiCalling)? {
        guard let url = FudpUrl.normalize(dockUrl) else { return nil }
        if let existing = clients[url] { return existing }
        if let since = failedAt[url], now.timeIntervalSince(since) < Self.retryCooldown {
            return nil
        }
        guard let connect else { return nil }

        do {
            let client = try await connect(url)
            clients[url] = client
            failedAt[url] = nil
            SystemLog.shared.info(SystemSource.dock, "Connected to \(url)")
            return client
        } catch {
            failedAt[url] = now
            SystemLog.shared.error(
                SystemSource.dock,
                "Could not connect to \(url)",
                detail: "\(error)\nNot retried for \(Int(Self.retryCooldown))s."
            )
            return nil
        }
    }

    /// Drop a client whose connection has died, so the next attempt
    /// opens a fresh one. Does *not* start the cooldown: a socket that
    /// broke mid-call is not evidence the server is down.
    public func invalidate(_ dockUrl: String) {
        guard let url = FudpUrl.normalize(dockUrl) else { return }
        // The own-DOCK client heals itself — it is a
        // `ReconnectingFapiClient` — and dropping it here would leave
        // the registry unable to rebuild it, since `connect` opens
        // *additional* clients, not the configured one.
        guard url != ownDockUrl else { return }
        clients[url] = nil
    }

    /// Mark a DOCK as refusing, starting its cooldown.
    public func markFailed(_ dockUrl: String, now: Date = Date()) {
        guard let url = FudpUrl.normalize(dockUrl) else { return }
        failedAt[url] = now
        invalidate(url)
    }

    /// The groups of one flavour whose DOCK last refused us — Android's
    /// red dot on a list row. A DOCK stays failing until a connection to
    /// it succeeds, not merely until its cooldown runs out.
    public func failingTargetIds(type: ImType) -> Set<String> {
        guard let entityType = Self.entityType(of: type) else { return [] }
        return Set(entries.values
            .filter { $0.entityType == entityType && failedAt[$0.dockUrl] != nil }
            .map(\.entityId))
    }

    /// Try the failing DOCKs of one flavour again now, ignoring their
    /// cooldowns — Android's `retryFailedDocks`, run when a list opens.
    /// Returns the groups whose DOCK still refuses.
    public func retryFailing(type: ImType, now: Date = Date()) async -> Set<String> {
        guard let entityType = Self.entityType(of: type) else { return [] }
        let urls = Set(entries.values
            .filter { $0.entityType == entityType && failedAt[$0.dockUrl] != nil }
            .map(\.dockUrl))
        for url in urls {
            failedAt[url] = nil
            _ = await client(for: url, now: now)
        }
        return failingTargetIds(type: type)
    }

    private static func entityType(of type: ImType) -> EntityType? {
        switch type {
        case .team: return .team
        case .square: return .square
        case .room: return .room
        case .p2p: return nil
        }
    }

    /// Forget every cooldown, so the next pass retries all of them. For
    /// the moment the app comes back to the foreground, where waiting
    /// out a timer the user did not start is just latency.
    public func clearCooldowns() {
        failedAt.removeAll()
        for url in unpaid.keys { unpaid[url]?.since = .distantPast }
    }

    // MARK: - balance

    /// A DOCK that answered 402: our prepaid balance with it ran out.
    public struct Unpaid: Sendable, Equatable, Identifiable {
        /// Normalised — see ``FudpUrl``.
        public let dockUrl: String
        /// The server's own words, e.g. "Insufficient balance for egress fee: 120 satoshi".
        public let message: String
        /// The groups (and our own inbox) whose messages are stuck behind it.
        public let recipientIds: [String]
        /// When it last refused. Drives the retry cooldown.
        public var since: Date
        /// The top-up we broadcast for it, while the server has yet to
        /// credit it.
        public var topUpTxid: String?
        public var topUpSentAt: Date?
        public var id: String { dockUrl }

        public init(dockUrl: String, message: String, recipientIds: [String] = [], since: Date = Date()) {
            self.dockUrl = dockUrl
            self.message = message
            self.recipientIds = recipientIds
            self.since = since
        }

        public enum Stage: Sendable, Equatable {
            /// Nothing paid yet.
            case needsPayment
            /// Paid; waiting for a block and the server's credit.
            case confirming(txid: String, sentAt: Date)
            /// Paid long enough ago that it should have landed and has
            /// not — dropped, double-spent, or paid to the wrong place.
            case lapsed(txid: String, sentAt: Date)
        }

        public func stage(now: Date = Date()) -> Stage {
            guard let topUpTxid, let topUpSentAt else { return .needsPayment }
            return now.timeIntervalSince(topUpSentAt) < DockRegistry.topUpConfirmWindow
                ? .confirming(txid: topUpTxid, sentAt: topUpSentAt)
                : .lapsed(txid: topUpTxid, sentAt: topUpSentAt)
        }
    }

    /// How long a top-up may take before it is presumed lost. A block is
    /// a minute and the server's scan another; half an hour is well past
    /// both and short enough that a payment that never landed is noticed
    /// the same session.
    public static let topUpConfirmWindow: TimeInterval = 30 * 60

    private var unpaid: [String: Unpaid] = [:]

    /// Record that `dockUrl` refused for want of balance.
    ///
    /// **Kept apart from ``markFailed(_:now:)`` on purpose.** That one
    /// drops the client and reads as "unreachable", which is exactly
    /// the wrong thing to tell a user whose server is up and simply
    /// waiting to be paid: the fix is a payment, not patience. The
    /// connection is fine and stays cached.
    public func markUnpaid(_ dockUrl: String, message: String, now: Date = Date()) {
        guard let url = FudpUrl.normalize(dockUrl) else { return }
        let ids = entries.values.filter { $0.dockUrl == url }.map(\.recipientId).sorted()
        // Every pass while a top-up confirms is another 402; it must not
        // forget the payment it is waiting on.
        let previous = unpaid[url]
        var entry = Unpaid(dockUrl: url, message: message, recipientIds: ids, since: now)
        entry.topUpTxid = previous?.topUpTxid
        entry.topUpSentAt = previous?.topUpSentAt
        unpaid[url] = entry
    }

    /// A top-up for `dockUrl` was broadcast. The entry stays until a
    /// call there succeeds — the only proof the credit arrived — and asks
    /// again on the next pass rather than after the cooldown.
    public func markTopUpSent(_ dockUrl: String, txid: String, now: Date = Date()) {
        guard let url = FudpUrl.normalize(dockUrl), unpaid[url] != nil else { return }
        unpaid[url]?.topUpTxid = txid
        unpaid[url]?.topUpSentAt = now
        unpaid[url]?.since = .distantPast
    }

    /// A call to `dockUrl` went through, so whatever balance it was
    /// short of has arrived.
    public func markPaid(_ dockUrl: String) {
        guard let url = FudpUrl.normalize(dockUrl) else { return }
        unpaid[url] = nil
    }

    /// Whether `dockUrl` refused for balance recently enough that asking
    /// again would only earn the same 402. Uses the same cooldown as an
    /// unreachable server: a top-up takes a block to confirm, so a
    /// minute between asks costs nothing.
    public func isAwaitingPayment(_ dockUrl: String, now: Date = Date()) -> Bool {
        guard let url = FudpUrl.normalize(dockUrl), let entry = unpaid[url] else { return false }
        return now.timeIntervalSince(entry.since) < Self.retryCooldown
    }

    /// Every DOCK currently refusing for balance, by URL.
    public func unpaidDocks() -> [Unpaid] {
        unpaid.values.sorted { $0.dockUrl < $1.dockUrl }
    }

    /// Ask an unpaid DOCK again on the next pass rather than after its
    /// cooldown — for the moment the user says they have paid.
    public func retryUnpaid(_ dockUrl: String) {
        guard let url = FudpUrl.normalize(dockUrl) else { return }
        unpaid[url]?.since = .distantPast
    }

    // MARK: - cursors

    /// Where the last fetch from this DOCK got to: the `[createTime,
    /// id]` of the final item seen.
    ///
    /// Cursors are what make polling cheap *and* what make it safe not
    /// to delete. A group's items are addressed to the group and every
    /// member fetches the same copy, so deleting one after reading it
    /// would take it from everybody else; the cursor is how we avoid
    /// re-reading it instead. They are persisted for the same reason —
    /// a relaunch that reset them would re-file every message the
    /// server is still holding.
    public func cursor(for dockUrl: String) -> [String]? {
        guard let url = FudpUrl.normalize(dockUrl) else { return nil }
        return cursors[url]
    }

    public func setCursor(_ cursor: [String]?, for dockUrl: String) {
        guard let url = FudpUrl.normalize(dockUrl) else { return }
        if let cursor, !cursor.isEmpty {
            cursors[url] = cursor
        } else {
            cursors[url] = nil
        }
        saveCursors()
    }

    /// Who among `asked` the cursor of `dockUrl` was not moved for. The cursor
    /// is one per DOCK, so what is waiting for them behind it has to be
    /// fetched from the start (Android's `DockFetchScheduler.catchUp`).
    public func newRecipients(at dockUrl: String, among asked: [String]) -> [String] {
        guard let url = FudpUrl.normalize(dockUrl), cursors[url] != nil else { return [] }
        if let again = askAgain.removeValue(forKey: url) {
            // No longer collected until a walk gets to its end again.
            collectedFor[url] = (collectedFor[url] ?? asked).filter { !again.contains($0) }
        }
        if let known = collectedFor[url] { return asked.filter { !known.contains($0) } }
        // A cursor from before this was kept: moved for the groups there, and
        // for us only at BASE, the one place our own messages were read.
        return url == ownDockUrl ? [] : asked.filter { $0 == ownFid }
    }

    /// Fetch everything a DOCK still has for one recipient again, at the next walk.
    public func fetchAgain(_ recipient: String, at dockUrl: String) {
        guard let url = FudpUrl.normalize(dockUrl) else { return }
        askAgain[url, default: []].insert(recipient)
    }

    /// A walk of `dockUrl` for `recipients` got to its end. One dropped here (a
    /// square left) is caught up again if it returns.
    public func markCollected(_ recipients: [String], at dockUrl: String) {
        guard let ownFid, let url = FudpUrl.normalize(dockUrl) else { return }
        let sorted = recipients.sorted()
        guard collectedFor[url] != sorted else { return }
        collectedFor[url] = sorted
        try? kv.put(collectedFor, namespace: Self.recipientsNamespace, key: ownFid)
    }

    /// Forget where we got to, so the next fetch collects everything
    /// the servers still hold. Costs a re-file of messages we already
    /// have — which ``MessagesStore`` keys by id, so it overwrites
    /// rather than duplicates — and nothing else.
    public func resetCursors() {
        cursors.removeAll()
        saveCursors()
    }

    private func loadCursorsIfNeeded(for fid: String) {
        guard cursorsLoadedFor != fid else { return }
        cursorsLoadedFor = fid
        cursors = (try? kv.get(
            [String: [String]].self, namespace: Self.cursorNamespace, key: fid
        )) ?? [:]
        collectedFor = (try? kv.get(
            [String: [String]].self, namespace: Self.recipientsNamespace, key: fid
        )) ?? [:]
    }

    private func saveCursors() {
        guard let ownFid else { return }
        try? kv.put(cursors, namespace: Self.cursorNamespace, key: ownFid)
    }
}
