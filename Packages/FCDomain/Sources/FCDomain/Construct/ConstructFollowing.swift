import Foundation
import FCStorage
import FCTransport

/// The four Construct records a contact can be followed for: what the
/// people you follow register, as ``FollowingSync`` does for writings.
public enum ConstructKind: String, Codable, Sendable, CaseIterable {
    case app
    case service
    case `protocol`
    case code

    /// The chain index this kind is read from.
    public var index: String { rawValue }
}

/// What happened to a followed Construct record since it was last seen.
///
/// **No "rated".** A rating moves `lastHeight` as an update does; the
/// sync refreshes the stored copy and says nothing, as for writings.
public enum ConstructChange: String, Codable, Sendable {
    case new
    case updated
    /// Stopped or closed: taken out of force.
    case stopped
}

/// What the sync reads from an app, service, protocol or code record.
public protocol FollowableConstruct: Codable, Sendable, Equatable {
    /// The record's id; nil for a draft that has none yet.
    var followId: String? { get }
    var owner: String? { get }
    var lastHeight: Int64? { get }
    var birthHeight: Int64? { get }
    var lastTxId: String? { get }
    var ver: String? { get }
    var isClosed: Bool { get }
    var isStopped: Bool { get }
    var onChain: Bool? { get set }
}

extension AppRecord: FollowableConstruct {
    public var followId: String? { id.isEmpty ? nil : id }
}
extension Service: FollowableConstruct {
    public var followId: String? { id }
}
extension ProtocolSpec: FollowableConstruct {
    public var followId: String? { id.isEmpty ? nil : id }
}
extension Code: FollowableConstruct {
    public var followId: String? { id.isEmpty ? nil : id }
}

/// A Construct record by a followed contact, with what changed and
/// whether it has been looked at since.
public struct FollowedConstruct<Record: FollowableConstruct>: Codable, Sendable, Equatable {
    public var record: Record
    public var change: ConstructChange
    /// True until the record is opened. Backlog rows start read.
    public var unread: Bool
    /// When the sync last changed ``change``; the sort key after unread-first.
    public var noticedAt: Date

    public init(record: Record, change: ConstructChange, unread: Bool, noticedAt: Date = Date()) {
        self.record = record
        self.change = change
        self.unread = unread
        self.noticedAt = noticedAt
    }
}

/// Per-session store of followed Construct records, one namespace per
/// kind, plus a cursor per kind. Kept apart from the panes' own caches,
/// as ``FollowingStore`` is, and apart from it too: its cursors are per
/// writing index.
public struct ConstructFollowingStore {

    static let cursorNamespace = "following.construct.cursors.v1"

    private let kv: EncryptedKVStore
    private let cursors: TypedStore<FollowCursor>

    public init(kv: EncryptedKVStore) {
        self.kv = kv
        self.cursors = TypedStore(kv: kv, namespace: Self.cursorNamespace)
    }

    func rows<R: FollowableConstruct>(_ kind: ConstructKind, as type: R.Type) -> TypedStore<FollowedConstruct<R>> {
        TypedStore(kv: kv, namespace: "following.construct.\(kind.rawValue).v1")
    }

    /// Unread first, then most recently noticed.
    public func list<R: FollowableConstruct>(_ kind: ConstructKind, as type: R.Type) throws -> [FollowedConstruct<R>] {
        try rows(kind, as: type).all().map(\.value).sorted { a, b in
            if a.unread != b.unread { return a.unread }
            return a.noticedAt > b.noticedAt
        }
    }

    /// Mark one row read. Returns whether anything changed.
    @discardableResult
    public func markRead<R: FollowableConstruct>(_ kind: ConstructKind, id: String, as type: R.Type) throws -> Bool {
        let store = rows(kind, as: type)
        guard var row = try store.get(id), row.unread else { return false }
        row.unread = false
        try store.put(row, key: id)
        return true
    }

    public func markAllRead<R: FollowableConstruct>(_ kind: ConstructKind, as type: R.Type) throws {
        let store = rows(kind, as: type)
        for (key, var row) in try store.all() where row.unread {
            row.unread = false
            try store.put(row, key: key)
        }
    }

    func cursor(_ kind: ConstructKind) throws -> FollowCursor {
        try cursors.get(kind.rawValue) ?? FollowCursor()
    }

    func setCursor(_ cursor: FollowCursor, for kind: ConstructKind) throws {
        try cursors.put(cursor, key: kind.rawValue)
    }
}

/// Fetches what followed contacts changed among one kind of Construct
/// record since the last pass.
///
/// **Only when asked.** A pane runs it when it opens on its Following
/// tab, and from that tab's Refresh — never at login or in the
/// background.
///
/// **Who is followed:** contacts followed for this kind — FEIP12
/// `follow` on and the kind not in `followMute`; see
/// ``Contact/isFollowed(_:)``.
///
/// **New, updated, stopped.** The record's last op, read from the kind's
/// `<index>_history`, says which: publish is new; update and recover
/// are updated; stop and close are stopped; anything else (a rating)
/// only refreshes the stored copy. When the history cannot be read, a
/// change of state or version decides. A FID followed for the first
/// time gets its latest ``backlogSize`` live records, stored read.
public struct ConstructFollowingSync {

    public static let backlogSize = 10
    static let pageSize = 100
    static let maxPages = 10

    let fapi: any FapiCalling
    let publish: PublishService
    let store: ConstructFollowingStore
    let contacts: ContactsStore

    public init(fapi: any FapiCalling, publish: PublishService, store: ConstructFollowingStore, contacts: ContactsStore) {
        self.fapi = fapi
        self.publish = publish
        self.store = store
        self.contacts = contacts
    }

    /// One pass of `kind`. Returns how many rows became unread. Throws
    /// when the chain could not be read; what was kept stays as it was.
    public func run<R: FollowableConstruct>(_ kind: ConstructKind, as type: R.Type) async throws -> Int {
        let followed = Set(((try? contacts.all()) ?? []).filter {
            $0.isFollowed(kind.rawValue) && $0.deletePendingTxid == nil
        }.map(\.id))
        let rows = store.rows(kind, as: type)

        // Drop rows whose owner is no longer followed.
        for (key, row) in try rows.all() where !followed.contains(row.record.owner ?? "") {
            try rows.delete(key)
        }

        var cursor = try store.cursor(kind)
        let known = followed.intersection(cursor.fids)
        let newcomers = followed.subtracting(cursor.fids).sorted()
        var maxSeen = cursor.height
        var bestHeight: Int64?
        var noticed = 0
        var capped = !known.isEmpty

        if !known.isEmpty {
            var after: [String]?
            // A stored row that moved, or one first seen that was born
            // before the cursor: its op says what the change was.
            var changed: [R] = []
            for _ in 0..<Self.maxPages {
                let page: Page<R> = try await search(
                    kind, owners: known.sorted(), fromHeight: cursor.height, after: after,
                    activeOnly: false, newestFirst: false, size: Self.pageSize
                )
                bestHeight = page.bestHeight ?? bestHeight
                for row in page.rows {
                    guard let id = row.followId, followed.contains(row.owner ?? "") else { continue }
                    maxSeen = max(maxSeen, row.lastHeight ?? 0)
                    if let existing = try rows.get(id) {
                        guard (row.lastHeight ?? 0) > (existing.record.lastHeight ?? 0) else { continue }
                        changed.append(row)
                    } else if (row.birthHeight ?? 0) >= cursor.height {
                        // Born since the last pass: plainly new. Published
                        // and stopped between two passes is still news.
                        let change: ConstructChange = (row.isStopped || row.isClosed) ? .stopped : .new
                        try rows.put(FollowedConstruct(record: row, change: change, unread: true), key: id)
                        noticed += 1
                    } else {
                        changed.append(row)
                    }
                }
                guard page.rows.count >= Self.pageSize, let last = page.last else {
                    capped = false
                    break
                }
                after = last
            }
            noticed += try await resolve(kind, changed, into: rows)
        }

        for fid in newcomers {
            let page: Page<R> = try await search(
                kind, owners: [fid], fromHeight: 0, after: nil,
                activeOnly: true, newestFirst: true, size: Self.backlogSize
            )
            bestHeight = page.bestHeight ?? bestHeight
            for row in page.rows where row.owner == fid {
                guard let id = row.followId else { continue }
                maxSeen = max(maxSeen, row.lastHeight ?? 0)
                if try rows.get(id) == nil {
                    try rows.put(FollowedConstruct(record: row, change: .new, unread: false), key: id)
                }
            }
        }

        cursor.height = FollowingSync.nextCursor(
            maxSeen: maxSeen, bestHeight: capped ? nil : bestHeight, old: cursor.height
        )
        cursor.fids = followed.sorted()
        try store.setCursor(cursor, for: kind)
        return noticed
    }

    /// Says what each changed row's last op was, and keeps it.
    private func resolve<R: FollowableConstruct>(
        _ kind: ConstructKind, _ changed: [R], into rows: TypedStore<FollowedConstruct<R>>
    ) async throws -> Int {
        guard !changed.isEmpty else { return 0 }
        let ops = (try? await publish.historyOps(index: kind.index, txids: changed.compactMap(\.lastTxId))) ?? [:]
        var noticed = 0
        for row in changed {
            guard let id = row.followId else { continue }
            let existing = try rows.get(id)
            let op = row.lastTxId.flatMap { ops[$0] }
            guard let change = Self.change(op: op, row: row, old: existing?.record) else {
                // A rating, or no news: refresh the copy, keep what it said.
                if var kept = existing {
                    kept.record = row
                    try rows.put(kept, key: id)
                }
                continue
            }
            if existing?.unread != true { noticed += 1 }
            try rows.put(FollowedConstruct(record: row, change: change, unread: true), key: id)
        }
        return noticed
    }

    /// The news in `op`, or, when the op is unknown, in how `row` differs from `old`.
    static func change<R: FollowableConstruct>(op: String?, row: R, old: R?) -> ConstructChange? {
        if let op {
            switch op {
            case "update", "recover": return .updated
            case "stop", "close": return .stopped
            case "publish", "register": return .new
            default: return nil
            }
        }
        guard let old else { return nil }
        let wasOut = old.isStopped || old.isClosed
        let isOut = row.isStopped || row.isClosed
        if isOut && !wasOut { return .stopped }
        if !isOut && wasOut { return .updated }
        if let ver = row.ver, ver != old.ver { return .updated }
        return nil
    }

    // MARK: - the query

    struct Page<R> {
        let rows: [R]
        let last: [String]?
        let bestHeight: Int64?
    }

    private func search<R: FollowableConstruct>(
        _ kind: ConstructKind, owners: [String], fromHeight: Int64, after: [String]?,
        activeOnly: Bool, newestFirst: Bool, size: Int
    ) async throws -> Page<R> {
        var query: [String: Any] = ["equals": ["fields": ["owner"], "values": owners]]
        if fromHeight > 0 { query["range"] = ["fields": ["lastHeight"], "gte": String(fromHeight)] }
        if activeOnly { query["terms"] = ["fields": ["active"], "values": ["true"]] }
        let order = newestFirst ? "desc" : "asc"
        var dict: [String: Any] = [
            "entity": kind.index,
            "query": query,
            "sort": [["field": "lastHeight", "order": order], ["field": "id", "order": order]],
            "size": String(size)
        ]
        if let after, !after.isEmpty { dict["after"] = after }
        let body = try JSONSerialization.data(withJSONObject: dict, options: [.sortedKeys])
        let reply = try await fapi.call(
            api: "base.search", params: nil, fcdsl: body, binary: nil,
            sid: nil, via: nil, maxCost: nil, timeoutMs: 15_000
        )
        let resp = reply.response
        if let code = resp.code, code != 0 {
            // 404 is the server's "nothing matched": an empty page.
            if code == 404 { return Page(rows: [], last: nil, bestHeight: resp.bestHeight) }
            throw SyncError.server(code: code, message: resp.message)
        }
        guard let data = resp.data else { return Page(rows: [], last: resp.last, bestHeight: resp.bestHeight) }
        let decoded = try JSONDecoder().decode([R].self, from: data).map { row -> R in
            var copy = row
            copy.onChain = true
            return copy
        }
        return Page(rows: decoded, last: resp.last, bestHeight: resp.bestHeight)
    }

    public enum SyncError: Error, CustomStringConvertible {
        case server(code: Int, message: String?)

        public var description: String {
            switch self {
            case let .server(code, message): return "FAPI \(code): \(message ?? "")"
            }
        }
    }
}

extension ActiveSession {
    /// The Construct Following feed for this session.
    public var constructFollowingSync: ConstructFollowingSync {
        ConstructFollowingSync(fapi: fapi, publish: publish, store: constructFollowing, contacts: contacts)
    }
}
