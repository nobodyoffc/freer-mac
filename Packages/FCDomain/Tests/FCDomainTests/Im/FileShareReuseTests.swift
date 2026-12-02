import XCTest
import FCCore
import FCTransport
@testable import FCDomain

/// Sharing a file we already uploaded reuses that encrypted copy on DISK —
/// its key recovered from our own kCipher — instead of uploading it again,
/// while DISK still holds it for long enough. Android's
/// `DataSyncManager.findReusableCipher`.
final class FileShareReuseTests: XCTestCase {

    private var baseDir: URL!
    private var workDir: URL!
    private var server: FakeDiskServer!

    override func setUpWithError() throws {
        baseDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("FileShareReuseTests-\(UUID().uuidString)")
        workDir = baseDir.appendingPathComponent("user-files")
        try FileManager.default.createDirectory(at: workDir, withIntermediateDirectories: true)
        server = FakeDiskServer()
    }

    override func tearDownWithError() throws {
        server = nil
        if let baseDir { try? FileManager.default.removeItem(at: baseDir) }
    }

    private struct Peer {
        let session: ActiveSession
        let share: FileShareService
        let privkey: Data
        let pubkey: Data
    }

    private func makePeer(_ byte: UInt8, label: String) throws -> Peer {
        let mgr = try ConfigureManager(baseDirectory: baseDir.appendingPathComponent("vault-\(label)"))
        let configure = try mgr.createConfigure(password: Data("pwd".utf8), kdfKind: .legacySha256)
        let privkey = Data(repeating: byte, count: 32)
        let info = try configure.addMain(privkey: privkey, label: label)
        let session = try configure.unlockMain(fid: info.fid, fapi: server)
        let sync = HatSyncService(
            disk: DiskService(fapi: server), hats: session.hats, files: session.files,
            serviceSid: "disk-svc-1"
        )
        return Peer(
            session: session,
            share: FileShareService(files: session.files, hats: session.hats, sync: sync),
            privkey: privkey,
            pubkey: try Secp256k1.publicKey(fromPrivateKey: privkey)
        )
    }

    private func conversation(_ type: ImType, _ id: String) -> Conversation {
        Conversation(id: Conversation.id(type: type, targetId: id), targetId: id, type: type)
    }

    private func share(_ peer: Peer, _ url: URL, to type: ImType, _ id: String) async throws -> ImMessage {
        try await peer.share.share(
            fileAt: url, in: conversation(type, id), as: peer.session.liveFid,
            ownPubkey: peer.pubkey, privkey: peer.privkey
        )
    }

    private func hat(of message: ImMessage) throws -> Hat {
        try Hat.fromJson(try XCTUnwrap(message.content))
    }

    private func writeFile(_ contents: String) throws -> URL {
        let url = workDir.appendingPathComponent("notes.txt")
        try Data(contents.utf8).write(to: url)
        return url
    }

    func testASecondShareReusesTheCopyAndItsKeyAndBothRecipientsOpenIt() async throws {
        let alice = try makePeer(0xA1, label: "alice")
        let url = try writeFile("the quick brown fox")

        let first = try await share(alice, url, to: .room, "room_1")
        XCTAssertEqual(server.putCount, 1)
        let second = try await share(alice, url, to: .team, "team_1")
        XCTAssertEqual(server.putCount, 1, "the copy already on DISK is reused, not uploaded again")

        let a = try hat(of: first), b = try hat(of: second)
        XCTAssertEqual(a.key, b.key)
        XCTAssertEqual(b.cipherIds, a.cipherIds)

        for (label, message) in [("bob", first), ("carol", second)] {
            let reader = try makePeer(label == "bob" ? 0xB2 : 0xC3, label: label)
            let landed = try await reader.share.download(message)
            XCTAssertEqual(try String(contentsOf: landed, encoding: .utf8), "the quick brown fox")
        }
    }

    /// The wire HAT names one copy — the one its key opens — and never this
    /// Mac's own paths.
    func testTheWireHatNamesOneCopyAndNoLocalPath() async throws {
        let alice = try makePeer(0xA1, label: "alice")
        let url = try writeFile("one copy only")
        _ = try await share(alice, url, to: .room, "room_1")

        // DISK lost the first copy, so the next share uploads a second one.
        let reused = try await share(alice, url, to: .room, "room_1")
        let firstCipher = try XCTUnwrap(try hat(of: reused).cipherIds?.first)
        server.drop(did: firstCipher)
        let message = try await share(alice, url, to: .room, "room_2")
        XCTAssertEqual(server.putCount, 2)

        let wire = try hat(of: message)
        XCTAssertEqual(wire.cipherIds?.count, 1)
        XCTAssertNotEqual(wire.cipherIds?.first, firstCipher)
        XCTAssertFalse(message.content!.contains("local://"))
        XCTAssertEqual(wire.locas, ["(sid)disk-svc-1"])

        let stored = try XCTUnwrap(try alice.session.hats.hat(id: try XCTUnwrap(wire.id)))
        XCTAssertEqual(stored.cipherIds?.count, 2, "the local record still knows both copies")
    }

    func testACopyAboutToExpireIsNotReused() async throws {
        let alice = try makePeer(0xA1, label: "alice")
        let url = try writeFile("short-lived")
        _ = try await share(alice, url, to: .room, "room_1")

        let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
        server.expireOnCheck = nowMs + HatSyncService.reuseMinRemainingMs - 60_000
        _ = try await share(alice, url, to: .room, "room_2")
        XCTAssertEqual(server.putCount, 2, "a copy with under a week left is uploaded afresh")

        server.expireOnCheck = nowMs + HatSyncService.reuseMinRemainingMs + 60 * 60_000
        _ = try await share(alice, url, to: .room, "room_3")
        XCTAssertEqual(server.putCount, 2, "one with longer left is reused")
    }

    func testWithoutThePrikeyEveryShareUploads() async throws {
        let alice = try makePeer(0xA1, label: "alice")
        let url = try writeFile("no key, no reuse")
        for room in ["room_1", "room_2"] {
            _ = try await alice.share.share(
                fileAt: url, in: conversation(.room, room), as: alice.session.liveFid, ownPubkey: alice.pubkey
            )
        }
        XCTAssertEqual(server.putCount, 2)
    }
}
