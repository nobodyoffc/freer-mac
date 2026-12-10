import XCTest
import FCStorage
@testable import FCDomain

/// ``FollowingSync``'s judgement of what changed, its cursor rule, and
/// ``FollowingStore``'s ordering and read marks.
final class FollowingTests: XCTestCase {

    private func text(
        _ id: String = "t1", ver: String? = "1", lastHeight: Int64, deleted: Bool = false
    ) -> TextRecord {
        TextRecord(
            id: id, title: "T", ver: ver, publisher: "F1",
            birthHeight: 100, lastHeight: lastHeight, deleted: deleted, onChain: true
        )
    }

    private func stored(_ r: TextRecord, unread: Bool = false) -> Followed<TextRecord> {
        Followed(record: r, change: .new, unread: unread)
    }

    // MARK: - classify

    func testSameHeightIsNoChange() {
        let row = text(lastHeight: 200)
        XCTAssertNil(FollowingSync.classify(row, against: stored(row)))
    }

    func testNewEditionIsUpdated() throws {
        let next = try XCTUnwrap(FollowingSync.classify(
            text(ver: "2", lastHeight: 300), against: stored(text(lastHeight: 200))
        ))
        XCTAssertEqual(next.change, .updated)
        XCTAssertTrue(next.unread)
        XCTAssertEqual(next.record.edition, 2)
    }

    func testDeleteIsDeleted() throws {
        let next = try XCTUnwrap(FollowingSync.classify(
            text(lastHeight: 300, deleted: true), against: stored(text(lastHeight: 200))
        ))
        XCTAssertEqual(next.change, .deleted)
        XCTAssertTrue(next.unread)
    }

    func testRecoverIsUpdated() throws {
        let next = try XCTUnwrap(FollowingSync.classify(
            text(lastHeight: 300), against: stored(text(lastHeight: 200, deleted: true))
        ))
        XCTAssertEqual(next.change, .updated)
    }

    /// A rating moves `lastHeight` and nothing a follower cares about:
    /// the copy is refreshed, the row stays read.
    func testRatingRefreshesSilently() throws {
        var rated = text(lastHeight: 300)
        rated.tRate = 4.5
        let next = try XCTUnwrap(FollowingSync.classify(rated, against: stored(text(lastHeight: 200))))
        XCTAssertEqual(next.change, .new)
        XCTAssertFalse(next.unread)
        XCTAssertEqual(next.record.tRate, 4.5)
    }

    // MARK: - cursor

    func testCursorNeverGoesBack() {
        XCTAssertEqual(FollowingSync.nextCursor(maxSeen: 50, bestHeight: nil, old: 80), 80)
    }

    func testCursorTakesHighestSeen() {
        XCTAssertEqual(FollowingSync.nextCursor(maxSeen: 500, bestHeight: nil, old: 80), 500)
    }

    /// A quiet pass still advances, to just behind the best height, so
    /// the next one does not read from zero.
    func testQuietPassUsesBestHeightLessSlack() {
        XCTAssertEqual(
            FollowingSync.nextCursor(maxSeen: 0, bestHeight: 1_000, old: 0),
            1_000 - FollowingSync.bestHeightSlack
        )
    }

    // MARK: - kinds

    func testKindsFollowTheRightFlag() {
        var c = Contact(id: "FEk41Kqjar45fLDriztUDTUkdki7mmcjWK")
        XCTAssertFalse(FollowedKind.text.follows(c))
        c.follow = true
        XCTAssertTrue(FollowedKind.statement.follows(c))
        XCTAssertTrue(FollowedKind.video.follows(c))
        XCTAssertTrue(c.isFollowed("code"))
        c.followMute = ["video", "somethingNew"]
        XCTAssertFalse(FollowedKind.video.follows(c))
        XCTAssertTrue(FollowedKind.text.follows(c))
        XCTAssertFalse(c.isFollowed("somethingNew"))
        c.active = false
        XCTAssertFalse(FollowedKind.statement.follows(c))
    }

    func testOlderSeeFlagsReadAsFollow() {
        var c = Contact(id: "FEk41Kqjar45fLDriztUDTUkdki7mmcjWK")
        c.seeStatement = true
        XCTAssertTrue(FollowedKind.statement.follows(c))
        XCTAssertFalse(FollowedKind.text.follows(c))
        XCTAssertFalse(c.isFollowed("app"))
        c.normalizeFollow()
        XCTAssertEqual(c.follow, true)
        XCTAssertEqual(c.followMute, Contact.followKinds.filter { $0 != "statement" })
        XCTAssertNil(c.seeStatement)
        XCTAssertTrue(FollowedKind.statement.follows(c))
        XCTAssertFalse(FollowedKind.text.follows(c))

        var w = Contact(id: "FEk41Kqjar45fLDriztUDTUkdki7mmcjWK")
        w.seeStatement = false
        w.seeWritings = true
        w.normalizeFollow()
        XCTAssertEqual(w.followMute, ["statement"])
        XCTAssertTrue(w.isFollowed("protocol"))

        var none = Contact(id: "FEk41Kqjar45fLDriztUDTUkdki7mmcjWK")
        none.seeStatement = false
        none.seeWritings = false
        none.normalizeFollow()
        XCTAssertEqual(none.follow, false)
        XCTAssertNil(none.followMute)
    }

    // MARK: - store

    func testUnreadFirstAndMarkRead() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("following-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let kv = try EncryptedKVStore(
            databasePath: dir.appendingPathComponent("store.sqlite").path,
            vaultKey: Data(repeating: 0x5A, count: 32)
        )
        let store = FollowingStore(kv: kv)
        try store.textRows.put(stored(text("a", lastHeight: 1)), key: "a")
        try store.textRows.put(stored(text("b", lastHeight: 2), unread: true), key: "b")

        XCTAssertEqual(try store.texts().map(\.id), ["b", "a"])
        XCTAssertEqual(store.unreadCount(.text), 1)
        XCTAssertTrue(try store.markRead(.text, id: "b"))
        XCTAssertFalse(try store.markRead(.text, id: "b"))
        XCTAssertEqual(store.unreadCount(.text), 0)
    }
}
