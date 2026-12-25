import XCTest
import FCCore
import FCTransport
import FCStorage
@testable import FCDomain

/// A Square game played between two sessions through the Square's DOCK
/// (GAME_SPEC §4): what is sent, what counts, and what becomes a chat row.
final class GameFlowTests: XCTestCase {

    private var baseDir: URL!
    private var manager: ConfigureManager!
    private let network = GameNetwork()

    private let squareId = "8e7d6c5b" + String(repeating: "0", count: 56)
    private let squareDock = "fudp://dock.square:8500"
    private var conversationId: String { Conversation.id(type: .square, targetId: squareId) }

    override func setUpWithError() throws {
        baseDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("GameFlowTests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: baseDir, withIntermediateDirectories: true)
        manager = try ConfigureManager(baseDirectory: baseDir)
    }

    override func tearDownWithError() throws {
        manager = nil
        if let baseDir { try? FileManager.default.removeItem(at: baseDir) }
    }

    /// A member of the Square, unless `members` leaves them out.
    private func session(_ byte: UInt8) async throws -> ActiveSession {
        let configure = try manager.createConfigure(password: Data("pwd-\(byte)".utf8), kdfKind: .legacySha256)
        let info = try configure.addMain(privkey: Data(repeating: byte, count: 32), label: "\(byte)")
        let own = "fudp://dock.own\(byte):8500"
        let session = try configure.unlockMain(fid: info.fid, fapi: network.server(own))
        let network = self.network
        await session.dockRegistry.configure(
            ownDockUrl: own, ownClient: network.server(own), connect: { network.server($0) }
        )
        return session
    }

    private func join(_ sessions: [ActiveSession], members: [ActiveSession]? = nil) async throws {
        let square = Square(
            name: "Square", members: (members ?? sessions).map(\.liveFid),
            home: [ServiceName.dock: squareDock], id: squareId
        )
        for s in sessions {
            try s.squares.upsert(square)
            try s.conversations.upsert(Conversation(id: conversationId, targetId: squareId, type: .square))
            await s.refreshDockRegistry()
        }
    }

    /// Send, wait for it to leave, and let everyone collect.
    private func play(_ json: String, by player: ActiveSession, seenBy all: [ActiveSession]) async throws {
        let sent = try player.sendGame(json, in: squareId)
        XCTAssertTrue(sent, json)
        // `sendGame` drains in the background too; whichever claims it sends it once.
        for _ in 0..<200 where try player.outbox.count() > 0 {
            _ = try await player.courier.drainOutbox(as: player.liveFid)
            try await Task.sleep(nanoseconds: 5_000_000)
        }
        XCTAssertEqual(try player.outbox.count(), 0)
        for s in all { try await collect(s) }
    }

    private func collect(_ s: ActiveSession) async throws {
        _ = try await s.courier.collect(as: s.liveFid, privkey: try s.livePrikey())
    }

    private func rows(_ s: ActiveSession) throws -> [ImMessage] {
        try s.chat.page(conversationId).messages
    }

    func testAGameIsPlayedThroughTheSquaresDock() async throws {
        let a = try await session(0xA1), b = try await session(0xB2), c = try await session(0xC3)
        let all = [a, b, c]
        try await join(all)
        XCTAssertTrue(a.canPlayGames(in: squareId))

        let id = GameContent.newGameId(challenger: a.liveFid)
        try await play(GameContent.challenge(id, clock: .slow), by: a, seenBy: all)
        // In either order: two drains may each take one.
        XCTAssertEqual(network.keptDays(squareDock).map { $0 ?? 0 }.sorted(), [0, 30],
                       "the challenge outlasts the game; the notice need not")
        for s in all {
            XCTAssertEqual(try rows(s).map(\.contentType), [.game], "one card, and no notice")
            XCTAssertEqual(s.gameBoard.game(id, in: squareId)?.status, .open)
        }
        XCTAssertEqual(try b.conversations.get(id: conversationId)?.unreadCount, 1, "a challenge is news")
        XCTAssertEqual(try a.conversations.get(id: conversationId)?.unreadCount ?? 0, 0)
        XCTAssertNil(a.gameBoard.pending(id))

        try await play(GameContent.accept(id), by: b, seenBy: all)
        XCTAssertEqual(network.keptDays(squareDock).last, 30)
        XCTAssertEqual(b.gamesAwaitingMe().map(\.game.id), [id])
        for s in all { try s.chat.markRead(conversationId) }

        try await play(GameContent.support(id, side: .black), by: c, seenBy: all)
        var moves = ""
        for (i, point) in ["hh", "aa", "hi", "ab", "hj", "ac", "hk", "ad", "hl"].enumerated() {
            moves += point
            try await play(GameContent.move(id, moves: moves), by: i % 2 == 0 ? b : a, seenBy: all)
        }
        for s in all {
            let game = try XCTUnwrap(s.gameBoard.game(id, in: squareId))
            XCTAssertEqual(game.end, .five)
            XCTAssertEqual(game.winner, b.liveFid)
            XCTAssertEqual(game.blackSupporters, [c.liveFid])
            XCTAssertEqual(try rows(s).count, 1, "moves are never rows")
        }
        XCTAssertEqual(try c.conversations.get(id: conversationId)?.unreadCount, 0, "a watcher is told of no move")
        XCTAssertEqual(try a.conversations.get(id: conversationId)?.unreadCount, 4, "a player is told of each turn, and the last move leaves none")

        // The state is the messages': it survives a restart, and goes with the thread.
        let again = GameBoard(kv: a.storage)
        XCTAssertEqual(again.game(id, in: squareId)?.moves, moves)
        try again.forget(squareId)
        XCTAssertNil(GameBoard(kv: a.storage).game(id, in: squareId))
    }

    func testNoTurnIsCountedForTheSquareOnScreen() async throws {
        let a = try await session(0xA1), b = try await session(0xB2)
        try await join([a, b])
        let id = GameContent.newGameId(challenger: a.liveFid)
        try await play(GameContent.challenge(id, clock: .live), by: a, seenBy: [a, b])
        try await play(GameContent.accept(id), by: b, seenBy: [a, b])
        a.gameBoard.activeSquareId = squareId
        try await play(GameContent.move(id, moves: "hh"), by: b, seenBy: [a, b])
        XCTAssertEqual(a.gamesAwaitingMe().count, 1)
        XCTAssertEqual(try a.conversations.get(id: conversationId)?.unreadCount ?? 0, 0)
    }

    /// GAME_SPEC §4: only the Square's own DOCK gives a game message its time,
    /// and a copy elsewhere must not make the real one look like a replay.
    func testACopyOnAnotherDockIsDroppedAndDoesNotBlockTheRealOne() async throws {
        let a = try await session(0xA1), b = try await session(0xB2)
        try await join([a, b])
        let id = GameContent.newGameId(challenger: a.liveFid)
        try await play(GameContent.challenge(id, clock: .live), by: a, seenBy: [])
        // The same signed items, planted on the DOCK Bob reads his own mail from.
        let other = "7f6e5d4c" + String(repeating: "0", count: 56)
        try b.squares.upsert(Square(
            name: "Other", members: [b.liveFid],
            home: [ServiceName.dock: "fudp://dock.own178:8500"], id: other
        ))
        await b.refreshDockRegistry()
        network.copy(from: squareDock, to: "fudp://dock.own178:8500", addressedTo: [squareId, other, b.liveFid])
        network.hide(squareDock, true)
        try await collect(b)
        XCTAssertNil(b.gameBoard.game(id, in: squareId))
        network.hide(squareDock, false)
        try await collect(b)
        XCTAssertEqual(b.gameBoard.game(id, in: squareId)?.status, .open)
    }

    func testAStrangersMessagesDoNotCount() async throws {
        let a = try await session(0xA1), b = try await session(0xB2), stranger = try await session(0xD4)
        // The stranger's own copy lists them; the chain and everyone else do not.
        try await join([stranger], members: [a, b, stranger])
        try await join([a, b])
        XCTAssertFalse(b.canPlayGames(in: "0" + squareId.dropFirst()), "a Square it is not in")
        let id = GameContent.newGameId(challenger: a.liveFid)
        network.squares[squareId] = [a.liveFid, b.liveFid]
        try await play(GameContent.challenge(id, clock: .live), by: a, seenBy: [a, b, stranger])
        try await play(GameContent.accept(id), by: stranger, seenBy: [a, b])
        XCTAssertEqual(a.gameBoard.game(id, in: squareId)?.status, .open)
        try await play(GameContent.accept(id), by: b, seenBy: [a])
        XCTAssertEqual(a.gameBoard.game(id, in: squareId)?.black, b.liveFid)
    }

    func testOneActAtATimeUntilItReturnsOrFails() async throws {
        let a = try await session(0xA1)
        let board = a.gameBoard
        let id = GameContent.newGameId(challenger: a.liveFid)
        let accept = try XCTUnwrap(GameContent.parse(GameContent.accept(id)))
        XCTAssertTrue(board.sending(accept, messageId: "m1", in: squareId, now: 1))
        XCTAssertFalse(board.sending(accept, messageId: "m2", in: squareId, now: 1))
        board.failed(messageId: "other")
        XCTAssertNotNil(board.pending(id))
        XCTAssertFalse(board.isUnsent(id))
        board.failed(messageId: "m1")
        XCTAssertNil(board.pending(id))
        XCTAssertTrue(board.isUnsent(id), "and the user is told")
        _ = try board.note(.init(dockId: "d", time: 2, sender: a.liveFid, messageId: "m1", content: GameContent.accept(id)),
                           in: squareId, now: 2)
        XCTAssertFalse(board.isUnsent(id), "it had arrived after all")
        XCTAssertTrue(board.sending(accept, messageId: "m3", in: squareId, now: 3))
        board.failed(messageId: "m3")
        XCTAssertTrue(board.sending(accept, messageId: "m4", in: squareId, now: 4))
        XCTAssertFalse(board.isUnsent(id), "tried again")
    }

    func testANewerChallengeReplacesACachedOne() throws {
        let kv = try EncryptedKVStore(databasePath: baseDir.appendingPathComponent("t.db").path,
                                      vaultKey: Data(repeating: 7, count: 32))
        let board = GameBoard(kv: kv)
        let a = "FEk41Kqjar45fLDriztUDTUkdki7mmcjWK", b = "F86zoAvNaQxEuYyvQssV5WxEzapNaiDtTW"
        let one = a + ".00000000000000a1", two = a + ".00000000000000a2"
        func item(_ t: Int64, _ sender: String, _ json: String) -> SquareGames.Item {
            .init(dockId: "d\(t)", time: t, sender: sender, messageId: "m\(t)", content: json)
        }
        let first = item(3, a, GameContent.challenge(one, clock: .live))
        XCTAssertEqual(try board.note(item(1, a, "nonsense"), in: squareId, now: 1), .ignored)
        XCTAssertEqual(try board.note(item(2, b, GameContent.challenge(one, clock: .live)), in: squareId, now: 2), .changed)
        XCTAssertNil(board.game(one, in: squareId), "not its own game id")
        XCTAssertEqual(try board.note(first, in: squareId, now: 3), .opened)
        XCTAssertEqual(try board.note(first, in: squareId, now: 3), .ignored)
        XCTAssertEqual(board.game(one, in: squareId)?.status, .open)
        _ = try board.note(item(4, a, GameContent.challenge(two, clock: .live)), in: squareId, now: 4)
        XCTAssertEqual(board.game(one, in: squareId)?.status, .replaced)
        XCTAssertEqual(board.game(two, in: squareId)?.status, .open)
    }

    func testRunningListsGamesInPlayThenOpenOnes() throws {
        let board = GameBoard(kv: try EncryptedKVStore(databasePath: baseDir.appendingPathComponent("r.db").path,
                                                       vaultKey: Data(repeating: 7, count: 32)))
        let a = "FEk41Kqjar45fLDriztUDTUkdki7mmcjWK", b = "F86zoAvNaQxEuYyvQssV5WxEzapNaiDtTW"
        let g1 = a + ".00000000000000a1", g2 = a + ".00000000000000a2", g3 = b + ".00000000000000b1"
        func note(_ t: Int64, _ sender: String, _ json: String) throws {
            _ = try board.note(.init(dockId: "d\(t)", time: t, sender: sender, messageId: "m\(t)", content: json),
                               in: squareId, now: t)
        }
        func ids(_ now: Int64) -> [String] { board.running(in: squareId, now: now).map(\.id) }
        try note(1, a, GameContent.challenge(g1, clock: .live))
        try note(2, b, GameContent.accept(g1))
        try note(3, a, GameContent.challenge(g2, clock: .live))
        try note(4, b, GameContent.challenge(g3, clock: .slow))
        XCTAssertEqual(ids(5), [g1, g3, g2])
        try note(6, a, GameContent.accept(g3))
        XCTAssertEqual(ids(7), [g3, g1, g2], "the latest active first")
        try note(8, b, GameContent.resign(g1))
        XCTAssertEqual(ids(9), [g3, g2])
        XCTAssertEqual(ids(3 + GameContent.Clock.live.acceptMs + 1), [g3], "nobody accepted in time")
    }

    /// What a later Freer adds must still show here as a card asking for an update.
    func testAGameNotKnownHereStillOpensACard() throws {
        let board = GameBoard(kv: try EncryptedKVStore(databasePath: baseDir.appendingPathComponent("u.db").path,
                                                       vaultKey: Data(repeating: 7, count: 32)))
        let a = "FEk41Kqjar45fLDriztUDTUkdki7mmcjWK", id = a + ".00000000000000a1"
        let chess = GameContent.challenge(id, clock: .live).replacingOccurrences(of: "gomoku", with: "chess")
        XCTAssertEqual(try board.note(.init(dockId: "d", time: 1, sender: a, messageId: "m", content: chess),
                                      in: squareId, now: 1), .opened)
        XCTAssertEqual(board.game(id, in: squareId)?.status, .unsupported)
        XCTAssertTrue(board.running(in: squareId, now: 2).isEmpty)
    }

    func testTheDockClockIsOursUntilItemsSayOtherwise() {
        var clock = DockClock()
        XCTAssertEqual(clock.at(1000), 1000)
        clock.arrived(900, now: 1000)
        clock.sent(1050, sentAt: 1000)
        XCTAssertEqual(clock.at(2000), 2000)
        clock.arrived(5030, now: 5000)
        XCTAssertEqual(clock.at(6000), 6030, "ours is slow")

        var fast = DockClock()
        fast.sent(700, sentAt: 1000)
        XCTAssertEqual(fast.at(2000), 1700, "ours is fast")
        fast.arrived(9100, now: 9000)
        XCTAssertEqual(fast.at(9100), 9200, "ours was set since")
    }

    func testAGameIsNeitherEditedNorWithdrawn() {
        for type in [ContentType.text, .game] {
            var m = ImMessage.make(type: .square, from: "me", to: squareId, contentType: type).named()
            m.content = "{}"
            m.status = .sent
            let now = m.timestamp! + 1000
            XCTAssertEqual(MessageAmend.canAmend(m, as: "me", nowMs: now), type == .text)
            let withdraw = MessageAmend.withdraw(of: m, fallbackText: "", nowMs: now)
            XCTAssertEqual(MessageAmend.isValid(withdraw, for: m), type == .text)
        }
    }

    func testTheWireOrdinalIsAndroids() {
        XCTAssertEqual(ContentType.game.wireOrdinal, 22)
    }
}

/// Every DOCK by its URL, stamping `createTime` as the real one does.
private final class GameNetwork: @unchecked Sendable {

    struct Item { let id: String, recipients: [String], payload: Data, time: Int64, maxDays: Int? }

    private let lock = NSLock()
    private var items: [String: [Item]] = [:]
    private var hidden: Set<String> = []
    private var next = 1
    var squares: [String: [String]] = [:]

    func server(_ url: String) -> GameDock { GameDock(network: self, url: FudpUrl.normalize(url) ?? url) }

    func keptDays(_ url: String) -> [Int?] {
        lock.withLock { (items[FudpUrl.normalize(url)!] ?? []).map(\.maxDays) }
    }

    func hide(_ url: String, _ on: Bool) {
        lock.withLock { _ = on ? hidden.insert(FudpUrl.normalize(url)!).inserted : hidden.remove(FudpUrl.normalize(url)!) != nil }
    }

    func copy(from: String, to: String, addressedTo recipients: [String]) {
        lock.withLock {
            for item in items[FudpUrl.normalize(from)!] ?? [] {
                items[FudpUrl.normalize(to)!, default: []].append(
                    Item(id: "copy-" + item.id, recipients: recipients, payload: item.payload, time: 1, maxDays: nil)
                )
            }
        }
    }

    func put(_ url: String, _ recipients: [String], _ payload: Data, _ maxDays: Int?) -> String {
        lock.withLock {
            let id = String(format: "dock-%04d", next)
            next += 1
            items[url, default: []].append(Item(
                id: id, recipients: recipients, payload: payload,
                time: Int64(Date().timeIntervalSince1970 * 1000), maxDays: maxDays
            ))
            return id
        }
    }

    func fetch(_ url: String, _ wanted: Set<String>) -> [Item] {
        lock.withLock {
            hidden.contains(url) ? [] : (items[url] ?? []).filter { !wanted.isDisjoint(with: $0.recipients) }
        }
    }
}

private final class GameDock: FapiCalling, @unchecked Sendable {

    let network: GameNetwork
    let url: String

    init(network: GameNetwork, url: String) {
        self.network = network
        self.url = url
    }

    func call(
        api: String, params: Data?, fcdsl: Data?, binary: Data?,
        sid: String?, via: String?, maxCost: Int64?, timeoutMs: Int
    ) async throws -> FapiClient.Reply {
        handle(api, params, fcdsl, binary)
    }

    func callWithHashedBinary(
        api: String, params: Data?, binary: Data, dataHash: String?,
        sid: String?, via: String?, maxCost: Int64?, timeoutMs: Int
    ) async throws -> FapiClient.Reply {
        handle(api, params, nil, binary)
    }

    private func handle(_ api: String, _ params: Data?, _ fcdsl: Data?, _ binary: Data?) -> FapiClient.Reply {
        func json(_ data: Data?) -> [String: Any] {
            data.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] } ?? [:]
        }
        let p = json(params)
        switch api {
        case "dock.put":
            return reply(["id": network.put(url, p["recipients"] as? [String] ?? [], binary ?? Data(), p["maxDays"] as? Int)])
        case "dock.fetch":
            let found = network.fetch(url, Set(p["recipientIds"] as? [String] ?? []))
            return reply(found.isEmpty ? nil : found.map {
                ["id": $0.id, "recipients": $0.recipients, "createTime": $0.time,
                 "dataType": "IM", "dataBase64": $0.payload.base64EncodedString()] as [String: Any]
            }, code: found.isEmpty ? 404 : 0)
        case "base.getByIds":
            let ids = json(fcdsl)["ids"] as? [String] ?? []
            var out: [String: Any] = [:]
            for id in ids { if let members = network.squares[id] { out[id] = ["id": id, "members": members] } }
            return reply(out)
        default:
            return reply(nil, code: 404)
        }
    }

    private func reply(_ data: Any?, code: Int = 0) -> FapiClient.Reply {
        var response = FapiResponse(code: code, message: code == 0 ? "ok" : "none")
        response.data = data.flatMap { try? JSONSerialization.data(withJSONObject: $0, options: [.fragmentsAllowed]) }
        return FapiClient.Reply(response: response, binary: nil, messageId: 1)
    }
}
