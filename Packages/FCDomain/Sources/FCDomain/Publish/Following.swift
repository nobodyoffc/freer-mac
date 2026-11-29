import Foundation
import FCStorage

/// What happened to a followed record since it was last seen.
///
/// **No "rated".** A rating moves `lastHeight` exactly as an edition
/// does, but nobody follows a freer to hear that a stranger scored
/// their work; the sync refreshes the stored copy and says nothing.
public enum FollowedChange: String, Codable, Sendable {
    case new
    case updated
    case deleted
}

/// A record by a followed freer, with what changed and whether it has
/// been looked at since.
///
/// One wrapper for all five Publish kinds; `Record` is ``TextRecord``,
/// ``MediaRecord`` or ``Statement``.
public struct Followed<Record: Codable & Sendable & Equatable & Identifiable>: Codable, Sendable, Equatable, Identifiable
where Record.ID == String {
    public var record: Record
    public var change: FollowedChange
    /// True until the reader is opened on it. Backlog rows — the ones
    /// fetched when a contact is first followed — start read: they are
    /// history, and a badge of forty on the first login is noise.
    public var unread: Bool
    /// When the sync last changed ``change``; the tab's sort key after
    /// unread-first.
    public var noticedAt: Date

    public var id: String { record.id }

    public init(record: Record, change: FollowedChange, unread: Bool, noticedAt: Date = Date()) {
        self.record = record
        self.change = change
        self.unread = unread
        self.noticedAt = noticedAt
    }
}

/// The five Publish kinds a contact can be followed for. Remark is not
/// one: a remark is a reply on somebody else's work, not a writing.
public enum FollowedKind: String, Codable, Sendable, CaseIterable {
    case statement
    case text
    case image
    case sound
    case video

    public init(_ media: MediaKind) {
        switch media {
        case .image: self = .image
        case .sound: self = .sound
        case .video: self = .video
        }
    }

    public var media: MediaKind? {
        switch self {
        case .image: return .image
        case .sound: return .sound
        case .video: return .video
        case .statement, .text: return nil
        }
    }

    /// The chain index this kind is read from.
    public var index: String {
        switch self {
        case .statement: return PublishService.statementIndex
        case .text: return PublishService.textIndex
        case .image, .sound, .video: return rawValue
        }
    }

    /// Statements follow `seeStatement`; everything else `seeWritings`.
    /// A contact that is deleted, or being deleted, follows nothing —
    /// the same rule ``ContactLabels`` uses for showing its name.
    public func follows(_ contact: Contact) -> Bool {
        if contact.active == false || contact.deletePendingTxid != nil { return false }
        switch self {
        case .statement: return contact.seeStatement == true
        default: return contact.seeWritings == true
        }
    }
}

/// How far the sync has read one index, and whose backlog it has
/// already fetched.
public struct FollowCursor: Codable, Sendable, Equatable {
    /// The highest height every FID in ``fids`` is known to be complete
    /// to. The next pass reads from here, inclusive.
    public var height: Int64
    /// FIDs already followed on this index. A followed FID missing from
    /// here is a newcomer, and gets a backlog fetch instead.
    public var fids: [String]

    public init(height: Int64 = 0, fids: [String] = []) {
        self.height = height
        self.fids = fids
    }
}

/// Per-session store of followed records, one namespace per kind, plus
/// the per-index cursors.
///
/// **Separate from the panes' own caches.** ``TextsStore`` and its
/// siblings hold this identity's shelf; ``TextsStore/replaceChainRows(with:complete:)``
/// prunes whatever the Mine fetch did not return, which would take a
/// followed freer's records with it.
public struct FollowingStore {

    static let cursorNamespace = "following.cursors.v1"

    private let kv: EncryptedKVStore
    private let cursors: TypedStore<FollowCursor>

    public init(kv: EncryptedKVStore) {
        self.kv = kv
        self.cursors = TypedStore(kv: kv, namespace: Self.cursorNamespace)
    }

    static func namespace(_ kind: FollowedKind) -> String { "following.\(kind.rawValue).v1" }

    var textRows: TypedStore<Followed<TextRecord>> {
        TypedStore(kv: kv, namespace: Self.namespace(.text))
    }
    var statementRows: TypedStore<Followed<Statement>> {
        TypedStore(kv: kv, namespace: Self.namespace(.statement))
    }
    func mediaRows(_ kind: MediaKind) -> TypedStore<Followed<MediaRecord>> {
        TypedStore(kv: kv, namespace: Self.namespace(FollowedKind(kind)))
    }

    // MARK: - reading

    /// Unread first, then most recently noticed.
    public func texts() throws -> [Followed<TextRecord>] {
        Self.ordered(try textRows.all().map(\.value))
    }

    public func statements() throws -> [Followed<Statement>] {
        Self.ordered(try statementRows.all().map(\.value))
    }

    public func media(_ kind: MediaKind) throws -> [Followed<MediaRecord>] {
        Self.ordered(try mediaRows(kind).all().map(\.value))
    }

    /// Unread rows of one kind — the sidebar badge.
    public func unreadCount(_ kind: FollowedKind) -> Int {
        switch kind {
        case .text: return ((try? textRows.all()) ?? []).filter { $0.value.unread }.count
        case .statement: return ((try? statementRows.all()) ?? []).filter { $0.value.unread }.count
        case .image, .sound, .video:
            return ((try? mediaRows(kind.media!).all()) ?? []).filter { $0.value.unread }.count
        }
    }

    static func ordered<R>(_ rows: [Followed<R>]) -> [Followed<R>] {
        rows.sorted { a, b in
            if a.unread != b.unread { return a.unread }
            return a.noticedAt > b.noticedAt
        }
    }

    // MARK: - marking

    /// Mark one row read. Returns whether anything changed, so a caller
    /// can skip the badge refresh for a row that was already read.
    @discardableResult
    public func markRead(_ kind: FollowedKind, id: String) throws -> Bool {
        switch kind {
        case .text: return try Self.markRead(textRows, id)
        case .statement: return try Self.markRead(statementRows, id)
        case .image, .sound, .video: return try Self.markRead(mediaRows(kind.media!), id)
        }
    }

    public func markAllRead(_ kind: FollowedKind) throws {
        switch kind {
        case .text: try Self.markAllRead(textRows)
        case .statement: try Self.markAllRead(statementRows)
        case .image, .sound, .video: try Self.markAllRead(mediaRows(kind.media!))
        }
    }

    private static func markRead<R>(_ store: TypedStore<Followed<R>>, _ id: String) throws -> Bool {
        guard var row = try store.get(id), row.unread else { return false }
        row.unread = false
        try store.put(row, key: id)
        return true
    }

    private static func markAllRead<R>(_ store: TypedStore<Followed<R>>) throws {
        for (key, var row) in try store.all() where row.unread {
            row.unread = false
            try store.put(row, key: key)
        }
    }

    // MARK: - cursors

    public func cursor(_ kind: FollowedKind) throws -> FollowCursor {
        try cursors.get(kind.rawValue) ?? FollowCursor()
    }

    func setCursor(_ cursor: FollowCursor, for kind: FollowedKind) throws {
        try cursors.put(cursor, key: kind.rawValue)
    }
}
