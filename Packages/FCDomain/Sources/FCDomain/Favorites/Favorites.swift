import Foundation
import FCStorage
import FCTransport

/// What a favorite can be. Raw values are the wire names in
/// FAVORITES_SPEC.md, shared with Freer Android (which has no `sound`).
public enum FavoriteKind: String, Codable, Sendable, CaseIterable {
    case text
    case image
    case sound
    case video
    case app
    case service
    case `protocol`
    case code

    public init(_ media: MediaKind) {
        switch media {
        case .image: self = .image
        case .sound: self = .sound
        case .video: self = .video
        }
    }

    /// The chain index `base.getByIds` reads this kind from.
    public var index: String {
        switch self {
        case .text: return PublishService.textIndex
        default: return rawValue
        }
    }
}

/// One favorite: a published record, named by its chain id, with the
/// copy last read from the chain so the tab can show it offline.
public struct Favorite: Codable, Sendable, Equatable, Identifiable {
    public var kind: FavoriteKind
    public var id: String
    /// Milliseconds since the epoch, as on Android.
    public var addedAt: Int64
    /// The record, JSON-encoded by the pane's own record type.
    public var snapshot: Data?
    /// The last refresh did not find the record. Kept anyway: it may
    /// be an indexer gap, and the user chose it.
    public var missing: Bool?

    public init(kind: FavoriteKind, id: String, addedAt: Int64, snapshot: Data?, missing: Bool? = nil) {
        self.kind = kind
        self.id = id
        self.addedAt = addedAt
        self.snapshot = snapshot
        self.missing = missing
    }

    /// The snapshot as `type`, or nil when there is none or it no
    /// longer decodes.
    public func record<R: Decodable>(as type: R.Type) -> R? {
        guard let snapshot else { return nil }
        return try? JSONDecoder().decode(type, from: snapshot)
    }
}

/// Per-identity favorites: one ordered array per kind, in the order the
/// user chose. Nothing here is carved, uploaded or sent.
public struct FavoritesStore {

    public static let namespace = "favorites.v1"
    /// Per kind. The next add is refused rather than something dropped.
    public static let maxPerKind = 200

    public enum AddResult: Equatable, Sendable { case added, already, full }

    private let inner: TypedStore<[Favorite]>

    public init(kv: EncryptedKVStore) {
        self.inner = TypedStore(kv: kv, namespace: Self.namespace)
    }

    /// This kind's favorites, in the user's order.
    public func list(_ kind: FavoriteKind) throws -> [Favorite] {
        try inner.get(kind.rawValue) ?? []
    }

    public func ids(_ kind: FavoriteKind) throws -> Set<String> {
        Set(try list(kind).map(\.id))
    }

    public func contains(_ kind: FavoriteKind, id: String) throws -> Bool {
        try list(kind).contains { $0.id == id }
    }

    /// Adds `record` at the top. One already there stays where it is.
    @discardableResult
    public func add<R: Encodable>(_ kind: FavoriteKind, id: String, record: R) throws -> AddResult {
        guard !id.isEmpty else { return .full }
        let snapshot = try? JSONEncoder().encode(record)
        var result = AddResult.added
        try inner.mutate(kind.rawValue) { current in
            var rows = current ?? []
            if rows.contains(where: { $0.id == id }) { result = .already; return rows }
            if rows.count >= Self.maxPerKind { result = .full; return rows }
            let now = Int64(Date().timeIntervalSince1970 * 1000)
            rows.insert(Favorite(kind: kind, id: id, addedAt: now, snapshot: snapshot), at: 0)
            return rows
        }
        return result
    }

    /// Adds several, the first given ending up on top. Returns how many
    /// were new, and whether the limit stopped any.
    @discardableResult
    public func add<R: Encodable>(_ kind: FavoriteKind, records: [(id: String, record: R)]) throws -> (added: Int, full: Bool) {
        var added = 0
        var full = false
        for item in records.reversed() {
            switch try add(kind, id: item.id, record: item.record) {
            case .added: added += 1
            case .full: full = true
            case .already: break
            }
        }
        return (added, full)
    }

    public func remove(_ kind: FavoriteKind, id: String) throws {
        try inner.mutate(kind.rawValue) { current in
            (current ?? []).filter { $0.id != id }
        }
    }

    /// Saves `ids` as the order; favorites not named keep their
    /// relative order after them.
    public func reorder(_ kind: FavoriteKind, ids: [String]) throws {
        try inner.mutate(kind.rawValue) { current in
            let rows = current ?? []
            let byId = Dictionary(rows.map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
            var placed = Set<String>()
            var out: [Favorite] = []
            for id in ids {
                if let row = byId[id], placed.insert(id).inserted { out.append(row) }
            }
            out += rows.filter { !placed.contains($0.id) }
            return out
        }
    }

    /// Takes a refresh: each id in `found` gets its new snapshot; each
    /// one absent is marked missing and keeps the snapshot it had.
    public func refreshed(_ kind: FavoriteKind, found: [String: Data]) throws {
        try inner.mutate(kind.rawValue) { current in
            (current ?? []).map { row in
                var copy = row
                if let data = found[row.id] {
                    copy.snapshot = data
                    copy.missing = nil
                } else {
                    copy.missing = true
                }
                return copy
            }
        }
    }
}

/// Reads favorites back from the chain: one `base.getByIds` per kind
/// (chunked at 100 ids, the endpoint's cap).
public struct FavoritesService: Sendable {

    public enum Failure: Error, CustomStringConvertible {
        case fapiNonZeroCode(api: String, code: Int, message: String?)
        case underlying(Error)

        public var description: String {
            switch self {
            case let .fapiNonZeroCode(api, code, message):
                return "FavoritesService: \(api) returned code=\(code) message=\(message ?? "<nil>")"
            case .underlying(let e):
                return "FavoritesService: \(e)"
            }
        }
    }

    public let fapi: any FapiCalling

    public init(fapi: any FapiCalling) {
        self.fapi = fapi
    }

    /// Re-reads `kind`'s favorites and decodes each with `type` — the
    /// same type the pane decodes chain rows with — so the stored
    /// snapshot is in that type's encoding.
    public func refresh<R: Codable>(
        _ kind: FavoriteKind, as type: R.Type, store: FavoritesStore, timeoutMs: Int = 15_000
    ) async throws {
        let ids = try store.list(kind).map(\.id)
        guard !ids.isEmpty else { return }
        var found: [String: Data] = [:]
        for start in stride(from: 0, to: ids.count, by: 100) {
            let chunk = Array(ids[start..<min(start + 100, ids.count)])
            let body: Data
            do {
                body = try JSONSerialization.data(
                    withJSONObject: ["entity": kind.index, "ids": chunk], options: [.sortedKeys]
                )
            } catch {
                throw Failure.underlying(error)
            }
            let reply = try await fapi.call(
                api: DirectoryService.getByIdsApi,
                params: nil, fcdsl: body, binary: nil,
                sid: nil, via: nil, maxCost: nil,
                timeoutMs: timeoutMs
            )
            let resp = reply.response
            if let code = resp.code, code != 0 {
                if code == 404 { continue }
                throw Failure.fapiNonZeroCode(
                    api: DirectoryService.getByIdsApi, code: code, message: resp.message
                )
            }
            guard let data = resp.data else { continue }
            let page: [String: R]
            do {
                page = try JSONDecoder().decode([String: R].self, from: data)
            } catch {
                throw Failure.underlying(error)
            }
            for (key, row) in page {
                if let encoded = try? JSONEncoder().encode(row) { found[key] = encoded }
            }
        }
        try store.refreshed(kind, found: found)
    }
}
