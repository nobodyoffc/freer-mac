import XCTest
import FCCore
import FCTransport
@testable import FCDomain

/// MessageForward. The cases are Android's `MessageForwardTest`; the last
/// ones send through ``ChatService/forward`` to check each copy is sealed for
/// the chat it goes to.
final class MessageForwardTests: XCTestCase {

    private let alice = "FEk41Kqjar45fLDriztUDTUkdki7mmcjWK"
    private let bob = "F86zoAvNaQxEuYyvQssV5WxEzapNaiDtTW"
    private let me = "FPL44YJRwPdd2ipziFvqq6y2tw4VnVvpAv"
    private let team = "a1b2c3"

    private func received(_ m: ImMessage) -> ImMessage {
        var m = m
        m.id = "00000000000000a1"
        m.status = .delivered
        return m
    }

    private func fileHat(key: String?, locas: [String]) -> Hat {
        var hat = Hat(name: "photo.jpg", locas: locas, id: "hat1")
        hat.key = key
        hat.cipherIds = ["cipher1"]
        return hat
    }

    private func hatMessage(_ hat: Hat, from: String? = nil) -> ImMessage {
        .hat(type: .p2p, from: from ?? alice, to: bob, hatJson: hat.wireJson())
    }

    func testTextIsCopiedAsANewTextFromTheForwarder() throws {
        var src = received(.text(type: .p2p, from: alice, to: bob, "hello"))
        src.replyToId = "00000000000000b2"
        let copy = try XCTUnwrap(MessageForward.copy(of: src, type: .team, from: me, to: team))
        XCTAssertEqual(copy.contentType, .text)
        XCTAssertEqual(copy.content, "hello")
        XCTAssertEqual(copy.type, .team)
        XCTAssertEqual(copy.senderId, me)
        XCTAssertEqual(copy.targetId, team)
        XCTAssertEqual(copy.status, .pending)
        XCTAssertNil(copy.id)
        XCTAssertNil(copy.replyToId)
    }

    func testFileKeepsKeyAndRemoteLocationsButDropsLocalOnes() throws {
        let hat = fileHat(key: "00ff", locas: ["local:///Users/someone/photo.jpg", "(sid)disk-svc-1"])
        let src = received(.hat(type: .room, from: alice, to: "room1", hatJson: hat.wireJson()))
        let copy = try XCTUnwrap(MessageForward.copy(of: src, type: .p2p, from: me, to: bob))
        XCTAssertEqual(copy.contentType, .hat)
        let out = try Hat.fromJson(try XCTUnwrap(copy.content))
        XCTAssertEqual(out.key, "00ff")
        XCTAssertEqual(out.locas, ["(sid)disk-svc-1"])
        XCTAssertFalse(copy.content!.contains("local://"))
    }

    func testFileIsNeverForwardedToAnUnencryptedSquare() throws {
        let file = received(hatMessage(fileHat(key: "00ff", locas: ["(sid)disk-svc-1"])))
        XCTAssertNil(MessageForward.copy(of: file, type: .square, from: me, to: "sq1"))
        XCTAssertNotNil(MessageForward.copy(of: file, type: .team, from: me, to: team))
        XCTAssertNotNil(MessageForward.copy(of: file, type: .room, from: me, to: "room1"))
        XCTAssertNotNil(MessageForward.copy(of: file, type: .p2p, from: me, to: alice))

        // Text still goes, so a mixed batch to a square keeps only the text.
        let text = received(.text(type: .p2p, from: alice, to: bob, "hi"))
        let out = MessageForward.copies(of: [text, file], type: .square, from: me, to: "sq1", nowMs: 1)
        XCTAssertEqual(out.map(\.contentType), [.text])
    }

    func testEncryptedFileWithoutKeyIsNotForwardable() {
        let src = received(hatMessage(fileHat(key: nil, locas: ["(sid)disk-svc-1"])))
        XCTAssertFalse(MessageForward.isForwardable(src))
    }

    func testOurFileStillUploadingIsNotForwardable() {
        var src = hatMessage(fileHat(key: "00ff", locas: ["(sid)disk-svc-1"]), from: me)
        XCTAssertEqual(src.status, .pending)
        XCTAssertFalse(MessageForward.isForwardable(src))
        src.status = .sent
        XCTAssertTrue(MessageForward.isForwardable(src))
    }

    func testVoiceCopiesItsAudio() throws {
        let audio = Data([1, 2, 3])
        let src = received(.voice(type: .p2p, from: alice, to: bob, metaJson: "{\"durationMs\":3}", data: audio))
        let copy = try XCTUnwrap(MessageForward.copy(of: src, type: .p2p, from: me, to: alice))
        XCTAssertEqual(copy.contentType, .voice)
        XCTAssertEqual(copy.data, audio)
        XCTAssertEqual(copy.content, "{\"durationMs\":3}")
    }

    func testNotForwardable() {
        var withdrawn = received(.text(type: .p2p, from: alice, to: bob, "x"))
        withdrawn.withdrawn = true
        XCTAssertFalse(MessageForward.isForwardable(withdrawn))

        XCTAssertFalse(MessageForward.isForwardable(received(.text(type: .p2p, from: alice, to: bob, "  "))))
        XCTAssertFalse(MessageForward.isForwardable(
            received(.voice(type: .p2p, from: alice, to: bob, metaJson: "{}", data: Data()))))
        var call = received(.text(type: .p2p, from: alice, to: bob, "{}"))
        call.contentType = .call
        XCTAssertFalse(MessageForward.isForwardable(call))

        var quarantined = received(.text(type: .p2p, from: alice, to: bob, "x"))
        quarantined.status = .quarantined
        XCTAssertFalse(MessageForward.isForwardable(quarantined))

        var sealed = received(.text(type: .room, from: alice, to: "room1", "x"))
        sealed.content = nil
        sealed.body = Data([9, 9, 9])
        XCTAssertFalse(MessageForward.isForwardable(sealed))
    }

    func testBatchKeepsOrderWithRisingTimestampsAndSkipsTheUnforwardable() {
        let a = received(.text(type: .p2p, from: alice, to: bob, "one"))
        var call = received(.text(type: .p2p, from: alice, to: bob, "{}"))
        call.contentType = .call
        let b = received(.text(type: .p2p, from: alice, to: bob, "two"))
        let out = MessageForward.copies(of: [a, call, b], type: .p2p, from: me, to: bob, nowMs: 1000)
        XCTAssertEqual(out.map(\.content), ["one", "two"])
        XCTAssertEqual(out.map(\.timestamp), [1000, 1001])
    }

    // MARK: - through ChatService

    private var baseDir: URL!

    override func tearDownWithError() throws {
        if let baseDir { try? FileManager.default.removeItem(at: baseDir) }
    }

    private func makeSession() throws -> ActiveSession {
        baseDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("MessageForwardTests-\(UUID().uuidString)")
        let manager = try ConfigureManager(baseDirectory: baseDir)
        let configure = try manager.createConfigure(password: Data("pwd".utf8), kdfKind: .legacySha256)
        let info = try configure.addMain(privkey: Data(repeating: 0xA1, count: 32), label: "A")
        return try configure.unlockMain(fid: info.fid, fapi: MockFapiClient())
    }

    private func open(_ session: ActiveSession, _ type: ImType, _ targetId: String) throws -> Conversation {
        var conversation = Conversation(
            id: Conversation.id(type: type, targetId: targetId), targetId: targetId, type: type
        )
        conversation.unreadCount = 0
        try session.conversations.upsert(conversation)
        return conversation
    }

    /// Each copy, and the comment after them, is filed in the target chat and
    /// queued sealed under that chat's key.
    func testForwardSealsEachCopyForTheTargetAndAppendsTheComment() throws {
        let session = try makeSession()
        let room = try open(session, .room, "room_b4c9a1f2e8d73065b4c9")
        let key = try session.symkeys.mint(for: room.targetId)
        let sources = [
            received(.text(type: .p2p, from: alice, to: bob, "one")),
            received(hatMessage(fileHat(key: "00ff", locas: ["(sid)disk-svc-1"]))),
        ]

        let sent = try session.chat.forward(sources, to: room, as: session.liveFid, comment: " see these ")
        XCTAssertEqual(sent.map(\.contentType), [.text, .hat, .text])
        XCTAssertEqual(sent.last?.content, "see these")
        XCTAssertEqual(Set(sent.compactMap(\.id)).count, 3, "each copy is a new message")
        XCTAssertFalse(sent.contains { $0.id == "00000000000000a1" })
        XCTAssertEqual(try session.messages.count(in: room.id), 3)

        for message in sent {
            let queued = try XCTUnwrap(try session.outbox.get(id: try XCTUnwrap(message.id))).message
            XCTAssertNil(queued.content, "sealed on the wire")
            var open = queued
            XCTAssertTrue(open.openBody(symkey: key.key))
            XCTAssertEqual(open.content, message.content)
        }
    }

    func testForwardingOnlyAFileToASquareSendsNothing() throws {
        let session = try makeSession()
        let square = try open(session, .square, "8e7d6c5b0000000000000000000000000000000000000000000000000000sqr1")
        let file = received(hatMessage(fileHat(key: "00ff", locas: ["(sid)disk-svc-1"])))
        XCTAssertEqual(try session.chat.forward([file], to: square, as: session.liveFid), [])
        XCTAssertEqual(try session.outbox.count(), 0)
    }
}
