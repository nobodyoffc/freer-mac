import Foundation
import FCStorage

/// Fetches what followed contacts have published since the last pass —
/// run once at login, and from a Following tab's Refresh.
///
/// **Who is followed.** Contacts followed for the kind — FEIP12
/// `follow` on and the kind not in `followMute` — for statements,
/// texts, images, sounds and
/// videos. See ``FollowedKind/follows(_:)``.
///
/// **Two fetches per index, at most.**
/// - A FID followed for the first time gets a **backlog**: its latest
///   ``backlogSize`` records, stored read, so the tab is not empty.
/// - Every FID followed before is covered by **one** query naming all
///   of them, from the index's cursor up — see
///   ``PublishService/fetchFollowedTexts(publishers:fromHeight:after:size:timeoutMs:)``.
///
/// **New, updated, deleted.** A record not stored before is new. A
/// stored one whose edition went up, or that was recovered, is
/// updated; one that became deleted is deleted. A `lastHeight` that
/// moved for neither reason is a rating, and only refreshes the copy.
/// A record never stored whose `lastHeight` moved is older than the
/// backlog; its history row says whether that was an edition.
public struct FollowingSync {

    public static let backlogSize = 10
    /// Page size of the incremental query, and how many pages one pass
    /// will read before it stops and leaves the rest for the next.
    static let pageSize = 100
    static let maxPages = 10
    /// How far behind the reported best height a cursor is placed when
    /// a pass saw no records at all — slack for an indexer that is a
    /// few blocks behind the chain it reports.
    static let bestHeightSlack: Int64 = 20

    public struct Report: Sendable, Equatable {
        /// Rows that became unread, per kind.
        public var noticed: [FollowedKind: Int] = [:]
        /// Kinds whose fetch failed, with the error. A failed kind
        /// leaves its cursor where it was.
        public var failures: [FollowedKind: String] = [:]

        public var totalNoticed: Int { noticed.values.reduce(0, +) }
    }

    let publish: PublishService
    let store: FollowingStore
    let contacts: ContactsStore

    public init(publish: PublishService, store: FollowingStore, contacts: ContactsStore) {
        self.publish = publish
        self.store = store
        self.contacts = contacts
    }

    /// Run every kind, or just `kinds`.
    public func run(_ kinds: [FollowedKind] = FollowedKind.allCases) async -> Report {
        var report = Report()
        let all = (try? contacts.all()) ?? []
        for kind in kinds {
            let fids = Set(all.filter { kind.follows($0) }.map(\.id))
            do {
                let n: Int
                switch kind {
                case .statement: n = try await syncStatements(fids)
                case .text: n = try await syncRecords(kind, fids, store.textRows, fetchTexts)
                case .image, .sound, .video:
                    let media = kind.media!
                    n = try await syncRecords(kind, fids, store.mediaRows(media)) { pubs, from, size, after in
                        try await publish.fetchFollowedMedia(
                            kind: media, publishers: pubs, fromHeight: from, after: after, size: size
                        )
                    }
                }
                if n > 0 { report.noticed[kind] = n }
            } catch {
                report.failures[kind] = String(describing: error)
            }
        }
        return report
    }

    private func fetchTexts(
        _ pubs: [String], _ from: Int64, _ size: Int, _ after: [String]?
    ) async throws -> PublishService.Page<TextRecord> {
        try await publish.fetchFollowedTexts(publishers: pubs, fromHeight: from, after: after, size: size)
    }

    // MARK: - texts and media

    private func syncRecords<R: FollowableRecord>(
        _ kind: FollowedKind,
        _ followed: Set<String>,
        _ rows: TypedStore<Followed<R>>,
        _ fetch: ([String], Int64, Int, [String]?) async throws -> PublishService.Page<R>
    ) async throws -> Int {
        try prune(rows, keeping: followed)
        var cursor = try store.cursor(kind)
        let known = followed.intersection(cursor.fids)
        let newcomers = followed.subtracting(cursor.fids).sorted()
        var maxSeen = cursor.height
        var bestHeight: Int64?
        var noticed = 0
        // Set when the incremental read stops at its page cap with more
        // to come: the cursor may then go no further than what was read.
        var capped = !known.isEmpty

        // Incremental first: its range starts at the old cursor, and a
        // backlog row would otherwise be read twice.
        if !known.isEmpty {
            var after: [String]?
            var ambiguous: [R] = []
            for _ in 0..<Self.maxPages {
                let page = try await fetch(known.sorted(), cursor.height, Self.pageSize, after)
                bestHeight = page.bestHeight ?? bestHeight
                for row in page.rows where followed.contains(row.publisher ?? "") {
                    maxSeen = max(maxSeen, row.lastHeight ?? 0)
                    if let existing = try rows.get(row.id) {
                        if let next = Self.classify(row, against: existing) {
                            if next.unread && !existing.unread { noticed += 1 }
                            try rows.put(next, key: row.id)
                        }
                    } else if (row.birthHeight ?? 0) >= cursor.height {
                        // Born since the last pass: plainly new. A
                        // deleted one is too — published and deleted
                        // between two logins is still news.
                        let change: FollowedChange = row.isDeleted ? .deleted : .new
                        try rows.put(Followed(record: row, change: change, unread: true), key: row.id)
                        noticed += 1
                    } else if !row.isDeleted {
                        ambiguous.append(row)
                    }
                }
                guard page.rows.count >= Self.pageSize, let last = page.last else {
                    capped = false
                    break
                }
                after = last
            }
            noticed += try await resolveAmbiguous(kind, ambiguous, into: rows)
        }

        // Backlog for each newcomer: its latest few, read.
        for fid in newcomers {
            let page: PublishService.Page<R> = try await fetchLatest(kind, fid)
            bestHeight = page.bestHeight ?? bestHeight
            for row in page.rows where row.publisher == fid {
                maxSeen = max(maxSeen, row.lastHeight ?? 0)
                if try rows.get(row.id) == nil {
                    try rows.put(Followed(record: row, change: .new, unread: false), key: row.id)
                }
            }
        }

        cursor.height = Self.nextCursor(
            maxSeen: maxSeen, bestHeight: capped ? nil : bestHeight, old: cursor.height
        )
        cursor.fids = followed.sorted()
        try store.setCursor(cursor, for: kind)
        return noticed
    }

    /// Records older than the cursor, never stored, whose `lastHeight`
    /// moved. Their latest history op says whether that was an edition
    /// or a recover (shown as updated) or a rating (not shown).
    private func resolveAmbiguous<R: FollowableRecord>(
        _ kind: FollowedKind, _ ambiguous: [R], into rows: TypedStore<Followed<R>>
    ) async throws -> Int {
        guard !ambiguous.isEmpty else { return 0 }
        let txids = ambiguous.compactMap(\.lastTxId)
        let ops = try await publish.historyOps(index: kind.index, txids: txids)
        var noticed = 0
        for row in ambiguous {
            guard let tx = row.lastTxId, let op = ops[tx], op == "update" || op == "recover" else {
                continue
            }
            try rows.put(Followed(record: row, change: .updated, unread: true), key: row.id)
            noticed += 1
        }
        return noticed
    }

    /// The stored row after `row` arrived, or nil when nothing worth
    /// storing changed.
    static func classify<R: FollowableRecord>(_ row: R, against existing: Followed<R>) -> Followed<R>? {
        let old = existing.record
        guard (row.lastHeight ?? 0) > (old.lastHeight ?? 0) else { return nil }
        var next = existing
        next.record = row
        if row.isDeleted && !old.isDeleted {
            next.change = .deleted
        } else if (!row.isDeleted && old.isDeleted) || row.edition > old.edition {
            next.change = .updated
        } else {
            // A rating, or nothing at all: refresh the copy and keep
            // what the row was already saying.
            return next
        }
        next.unread = true
        next.noticedAt = Date()
        return next
    }

    private func fetchLatest<R: FollowableRecord>(
        _ kind: FollowedKind, _ fid: String
    ) async throws -> PublishService.Page<R> {
        switch kind {
        case .text:
            let page = try await publish.fetchTexts(publisher: fid, deleted: false, size: Self.backlogSize)
            return PublishService.Page(
                rows: page.rows.compactMap { $0 as? R }, last: page.last,
                total: page.total, bestHeight: page.bestHeight
            )
        case .image, .sound, .video:
            let page = try await publish.fetchMedia(
                kind: kind.media!, publisher: fid, deleted: false, size: Self.backlogSize
            )
            return PublishService.Page(
                rows: page.rows.compactMap { $0 as? R }, last: page.last,
                total: page.total, bestHeight: page.bestHeight
            )
        case .statement:
            return PublishService.Page(rows: [], last: nil, total: 0, bestHeight: nil)
        }
    }

    // MARK: - statements

    /// Statements are never updated or deleted, so this is the same
    /// shape with only "new".
    private func syncStatements(_ followed: Set<String>) async throws -> Int {
        let rows = store.statementRows
        try prune(rows, keeping: followed)
        var cursor = try store.cursor(.statement)
        let known = followed.intersection(cursor.fids)
        let newcomers = followed.subtracting(cursor.fids).sorted()
        var maxSeen = cursor.height
        var bestHeight: Int64?
        var noticed = 0
        // Set when the incremental read stops at its page cap with more
        // to come: the cursor may then go no further than what was read.
        var capped = !known.isEmpty

        if !known.isEmpty {
            var after: [String]?
            for _ in 0..<Self.maxPages {
                let page = try await publish.fetchFollowedStatements(
                    publishers: known.sorted(), fromHeight: cursor.height,
                    after: after, size: Self.pageSize
                )
                bestHeight = page.bestHeight ?? bestHeight
                for row in page.rows where followed.contains(row.publisher ?? "") {
                    maxSeen = max(maxSeen, row.birthHeight ?? 0)
                    guard try rows.get(row.id) == nil else { continue }
                    try rows.put(Followed(record: row, change: .new, unread: true), key: row.id)
                    noticed += 1
                }
                guard page.rows.count >= Self.pageSize, let last = page.last else {
                    capped = false
                    break
                }
                after = last
            }
        }

        for fid in newcomers {
            let page = try await publish.fetchStatements(publisher: fid, size: Self.backlogSize)
            bestHeight = page.bestHeight ?? bestHeight
            for row in page.rows where row.publisher == fid {
                maxSeen = max(maxSeen, row.birthHeight ?? 0)
                if try rows.get(row.id) == nil {
                    try rows.put(Followed(record: row, change: .new, unread: false), key: row.id)
                }
            }
        }

        cursor.height = Self.nextCursor(
            maxSeen: maxSeen, bestHeight: capped ? nil : bestHeight, old: cursor.height
        )
        cursor.fids = followed.sorted()
        try store.setCursor(cursor, for: .statement)
        return noticed
    }

    // MARK: - shared

    /// Drop rows whose publisher is no longer followed for this kind —
    /// the flag turned off, or the contact deleted.
    private func prune<R>(_ rows: TypedStore<Followed<R>>, keeping followed: Set<String>) throws
    where R: PublisherBearing {
        for (key, row) in try rows.all() where !followed.contains(row.record.publisher ?? "") {
            try rows.delete(key)
        }
    }

    /// Where the next pass starts. The highest height a record was seen
    /// at is safe — the indexer works in height order, so everything
    /// below it was there to be read. When nothing was seen at all, the
    /// reported best height less some slack, so a quiet contact does
    /// not cost a read from height zero next time.
    static func nextCursor(maxSeen: Int64, bestHeight: Int64?, old: Int64) -> Int64 {
        let quiet = max(0, (bestHeight ?? 0) - bestHeightSlack)
        return max(old, maxSeen, quiet)
    }
}

// MARK: - record shape

/// The one field ``FollowingSync/prune(_:keeping:)`` needs from all three
/// record types.
public protocol PublisherBearing {
    var publisher: String? { get }
}

/// What the sync reads from a text or media record.
public protocol FollowableRecord: PublisherBearing, Codable, Sendable, Equatable, Identifiable
where ID == String {
    var lastHeight: Int64? { get }
    var birthHeight: Int64? { get }
    var lastTxId: String? { get }
    var isDeleted: Bool { get }
    var edition: Int { get }
}

extension TextRecord: FollowableRecord {}
extension MediaRecord: FollowableRecord {}
extension Statement: PublisherBearing {}
