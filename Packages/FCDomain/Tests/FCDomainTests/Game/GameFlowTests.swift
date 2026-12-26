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
    private var square: GameChat { GameChat(.square, squareId) }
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
        let record = Square(
            name: "Square", members: (members ?? sessions).map(\.liveFid),
            home: [ServiceName.dock: squareDock], id: squareId
        )
        for s in sessions {
            try s.squares.upsert(record)
            try s.conversations.upsert(Conversation(id: conversationId, targetId: squareId, type: .square))
            await s.refreshDockRegistry()
        }
    }

    /// Send, wait for it to leave, and let everyone collect.
    private func play(_ json: String, by player: ActiveSession, seenBy all: [ActiveSession], in chat: GameChat? = nil) async throws {
        let sent = try player.sendGame(json, in: chat ?? square)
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
        XCTAssertTrue(a.canPlayGames(in: square))

        let id = GameContent.newGameId(challenger: a.liveFid)
        try await play(GameContent.challenge(.gomoku, id, clock: .slow), by: a, seenBy: all)
        // In either order: two drains may each take one.
        XCTAssertEqual(network.keptDays(squareDock).map { $0 ?? 0 }.sorted(), [0, 30],
                       "the challenge outlasts the game; the notice need not")
        for s in all {
            XCTAssertEqual(try rows(s).map(\.contentType), [.game], "one card, and no notice")
            XCTAssertEqual(s.gameBoard.game(id, in: square)?.status, .open)
        }
        XCTAssertEqual(try b.conversations.get(id: conversationId)?.unreadCount, 1, "a challenge is news")
        XCTAssertEqual(try a.conversations.get(id: conversationId)?.unreadCount ?? 0, 0)
        XCTAssertNil(a.gameBoard.pending(id))

        try await play(GameContent.accept(.gomoku, id), by: b, seenBy: all)
        XCTAssertEqual(network.keptDays(squareDock).last, 30)
        XCTAssertEqual(b.gamesAwaitingMe().map(\.game.id), [id])
        for s in all { try s.chat.markRead(conversationId) }

        try await play(GameContent.support(.gomoku, id, side: .first), by: c, seenBy: all)
        var moves = ""
        for (i, point) in ["hh", "aa", "hi", "ab", "hj", "ac", "hk", "ad", "hl"].enumerated() {
            moves += point
            try await play(GameContent.move(.gomoku, id, moves: moves), by: i % 2 == 0 ? b : a, seenBy: all)
        }
        for s in all {
            let game = try XCTUnwrap(s.gameBoard.game(id, in: square))
            XCTAssertEqual(game.end, .five)
            XCTAssertEqual(game.winner, b.liveFid)
            XCTAssertEqual(game.firstSupporters, [c.liveFid])
            XCTAssertEqual(try rows(s).count, 1, "moves are never rows")
        }
        XCTAssertEqual(try c.conversations.get(id: conversationId)?.unreadCount, 0, "a watcher is told of no move")
        XCTAssertEqual(try a.conversations.get(id: conversationId)?.unreadCount, 4, "a player is told of each turn, and the last move leaves none")

        // The state is the messages': it survives a restart, and goes with the thread.
        let again = GameBoard(kv: a.storage)
        XCTAssertEqual(again.game(id, in: square)?.moves, moves)
        try again.forget(square)
        XCTAssertNil(GameBoard(kv: a.storage).game(id, in: square))
    }

    func testAGameOfGoIsCounted() async throws {
        let a = try await session(0xA1), b = try await session(0xB2), all = [a, b]
        try await join(all)
        let id = GameContent.newGameId(challenger: a.liveFid)
        try await play(GameContent.challenge(.go9, id, clock: .slow), by: a, seenBy: all)
        try await play(GameContent.accept(.go9, id), by: b, seenBy: all)
        for (i, moves) in ["ee", "eeaa", "eeaatt", "eeaatttt"].enumerated() {
            try await play(GameContent.move(.go9, id, moves: moves), by: i % 2 == 0 ? b : a, seenBy: all)
        }
        for s in all { try s.chat.markRead(conversationId) }
        try await play(GameContent.mark(.go9, id, n: 4, dead: "aa"), by: b, seenBy: all)
        XCTAssertEqual(try a.conversations.get(id: conversationId)?.unreadCount, 1, "the marking waits for them")
        XCTAssertEqual(a.gamesAwaitingMe().map(\.game.id), [id])
        XCTAssertEqual(b.gamesAwaitingMe().count, 0)
        try await play(GameContent.judge(.go9, id, n: 4, agree: true), by: a, seenBy: all)
        for s in all {
            let game = try XCTUnwrap(s.gameBoard.game(id, in: square))
            XCTAssertEqual(game.end, .score)
            XCTAssertEqual(game.winner, b.liveFid)
            XCTAssertEqual(game.dead, "aa")
        }
    }

    /// Moves missing in between: the chat's DOCK is asked for all of it again, once.
    func testAGapHasTheChatFetchedAgain() async throws {
        let a = try await session(0xA1), b = try await session(0xB2)
        try await join([a, b])
        let registry = a.dockRegistry
        await registry.setCursor(["1", "x"], for: squareDock)
        await registry.markCollected([squareId], at: squareDock)
        let id = GameContent.newGameId(challenger: a.liveFid)
        let acts = [(a, GameContent.challenge(.go9, id, clock: .slow)), (b, GameContent.accept(.go9, id)),
                    (b, GameContent.move(.go9, id, moves: "ee")), (b, GameContent.move(.go9, id, moves: "eeaatt"))]
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        let messages = acts.map { by, json in
            var m = ImMessage.make(type: .square, from: by.liveFid, to: squareId, contentType: .game).named()
            m.content = json
            return m
        }
        for (i, m) in messages.enumerated().prefix(3) { _ = try a.gameHooks.take(m, "d\(i)", now + Int64(i)) }
        try await Task.sleep(for: .milliseconds(100))
        var asked = await registry.newRecipients(at: squareDock, among: [squareId])
        XCTAssertEqual(asked, [], "nothing is missing")

        _ = try a.gameHooks.take(messages[3], "d3", now + 3)
        XCTAssertEqual(a.gameBoard.game(id, in: square)?.isCatchingUp, true)
        for _ in 0..<100 where asked.isEmpty {
            try await Task.sleep(for: .milliseconds(20))
            asked = await registry.newRecipients(at: squareDock, among: [squareId])
        }
        XCTAssertEqual(asked, [squareId])
        asked = await registry.newRecipients(at: squareDock, among: [squareId])
        XCTAssertEqual(asked, [squareId], "until a walk gets to its end")
        await registry.markCollected([squareId], at: squareDock)
        a.fillGame(id, in: square)
        try await Task.sleep(for: .milliseconds(100))
        asked = await registry.newRecipients(at: squareDock, among: [squareId])
        XCTAssertEqual(asked, [], "once for one position")
    }

    // MARK: - Rooms

    private let roomId = "room_707f4c0a090478bc9cd3"
    private let roomDock = "fudp://dock.room:8500"
    private var room: GameChat { GameChat(.room, roomId) }

    /// `s` holds the Room with these members, and its key when given.
    private func hold(_ s: ActiveSession, owner: ActiveSession, members: [ActiveSession], key: Data?) async throws {
        var record = Room(owner: owner.liveFid, name: "Room", members: members.map(\.liveFid), symkeyVersion: 1,
                          home: [ServiceName.dock: roomDock])
        record.id = roomId
        try s.rooms.upsert(record)
        if let key { _ = try s.symkeys.store(key, for: roomId, version: 1) }
        try s.conversations.upsert(Conversation(id: room.conversationId, targetId: roomId, type: .room))
        await s.refreshDockRegistry()
    }

    private func cards(_ s: ActiveSession) throws -> [ContentType?] {
        try s.chat.page(room.conversationId).messages.map(\.contentType)
    }

    func testARoomGameIsSealedAndPlayed() async throws {
        let a = try await session(0xA1), b = try await session(0xB2), key = Data(repeating: 9, count: 32)
        for s in [a, b] { try await hold(s, owner: a, members: [a, b], key: key) }
        XCTAssertTrue(b.canPlayGames(in: room))
        let id = GameContent.newGameId(challenger: a.liveFid)
        try await play(GameContent.challenge(.gomoku, id, clock: .slow), by: a, seenBy: [a, b], in: room)
        XCTAssertEqual(network.keptDays(roomDock).map { $0 ?? 0 }.sorted(), [0, 30])
        for wire in network.payloads(roomDock) {
            let m = try ImMessage.fromWireBytes(wire)
            XCTAssertTrue(m.isSealed, "\(String(describing: m.contentType)) went out in the clear")
        }
        for s in [a, b] { XCTAssertEqual(try cards(s), [.game], "one card, and no notice") }
        try await play(GameContent.accept(.gomoku, id), by: b, seenBy: [a, b], in: room)
        XCTAssertEqual(network.keptDays(roomDock).last, 30)
        XCTAssertEqual(b.gamesAwaitingMe().map(\.chat.targetId), [roomId])
        try await play(GameContent.move(.gomoku, id, moves: "hh"), by: b, seenBy: [a, b], in: room)
        for s in [a, b] { XCTAssertEqual(s.gameBoard.game(id, in: room)?.moves, "hh") }
        XCTAssertNil(a.gameBoard.game(id, in: GameChat(.square, roomId)), "a Room's games are not a Square's")
        a.forgetGames(of: try XCTUnwrap(a.conversations.get(id: room.conversationId)))
        XCTAssertNil(a.gameBoard.game(id, in: room))
    }

    /// GAME_SPEC §4: what came before its key, or before its sender was on
    /// the list, counts when that arrives, at its DOCK time.
    func testARoomsMessagesWaitForTheirKeyAndTheMemberList() async throws {
        let a = try await session(0xA1), b = try await session(0xB2)
        let late = try await session(0xC3), stale = try await session(0xD4)
        let key = Data(repeating: 9, count: 32), all = [a, b, late, stale]
        for s in [a, b] { try await hold(s, owner: a, members: all, key: key) }
        try await hold(late, owner: a, members: all, key: nil)
        try await hold(stale, owner: a, members: [a, stale], key: key)

        let id = GameContent.newGameId(challenger: a.liveFid)
        try await play(GameContent.challenge(.gomoku, id, clock: .slow), by: a, seenBy: all, in: room)
        try await play(GameContent.accept(.gomoku, id), by: b, seenBy: all, in: room)
        try await play(GameContent.move(.gomoku, id, moves: "hh"), by: b, seenBy: all, in: room)

        XCTAssertNil(late.gameBoard.game(id, in: room))
        XCTAssertEqual(late.heldGameKeyVersions(inRoom: roomId), [1, 1, 1])
        XCTAssertGreaterThan(try late.outbox.count(), 0, "and the key is asked for")
        XCTAssertEqual(stale.gameBoard.game(id, in: room)?.status, .open)

        _ = try late.symkeys.store(key, for: roomId, version: 1)
        late.retryHeldGames(inRoom: roomId)
        try await hold(stale, owner: a, members: all, key: nil)
        for s in [late, stale] {
            XCTAssertEqual(s.gameBoard.game(id, in: room)?.moves, "hh")
            XCTAssertEqual(try cards(s), [.game])
            XCTAssertTrue(s.heldGames.held(in: room).isEmpty)
            XCTAssertEqual(s.gameBoard.game(id, in: room), a.gameBoard.game(id, in: room))
        }
    }

    /// A Room just accepted is read at once: our own challenge comes back.
    func testAGameStartedInARoomJustAcceptedComesBack() async throws {
        let owner = try await session(0xA1), guest = try await session(0xB2)
        for s in [owner, guest] { await s.refreshDockRegistry() }
        let created = try owner.roomService.create(
            name: "Room", owner: owner.liveFid, invite: [guest.liveFid], home: [ServiceName.dock: roomDock],
            pubkeys: { _ in try Secp256k1.publicKey(fromPrivateKey: Data(repeating: 0xB2, count: 32)) }
        )
        let id = try XCTUnwrap(created.room.id), json = try XCTUnwrap(created.invitations.first?.content)
        _ = try guest.roomService.acceptInvite(roomInfoJson: json, as: guest.liveFid)
        try guest.roomConversations.sync(id)
        let joined = await guest.refreshDockRegistryIfStale()
        XCTAssertTrue(joined)
        let again = await guest.refreshDockRegistryIfStale()
        XCTAssertFalse(again)

        let chat = GameChat(.room, id), game = GameContent.newGameId(challenger: guest.liveFid)
        try await play(GameContent.challenge(.gomoku, game, clock: .slow), by: guest, seenBy: [guest], in: chat)
        XCTAssertNil(guest.gameBoard.pending(game), "no longer Sending…")
        XCTAssertEqual(guest.gameBoard.game(game, in: chat)?.status, .open)
    }

    func testAnUnsealedGameMessageInARoomIsIgnored() async throws {
        let a = try await session(0xA1), b = try await session(0xB2), key = Data(repeating: 9, count: 32)
        for s in [a, b] { try await hold(s, owner: a, members: [a, b], key: key) }
        let id = GameContent.newGameId(challenger: a.liveFid)
        var m = ImMessage.make(type: .room, from: a.liveFid, to: roomId, contentType: .game).named()
        m.content = GameContent.challenge(.gomoku, id, clock: .live)
        XCTAssertEqual(try b.gameHooks.take(m, "d1", 1), .done)
        XCTAssertNil(b.gameBoard.game(id, in: room))
        try a.symkeys.seal(&m, for: roomId)
        XCTAssertEqual(try b.gameHooks.take(m, "d1", 1), .done)
        XCTAssertNotNil(b.gameBoard.game(id, in: room))
    }

    func testHeldMessagesAreLimitedAndExpire() throws {
        let held = HeldGames(kv: try EncryptedKVStore(databasePath: baseDir.appendingPathComponent("h.db").path,
                                                      vaultKey: Data(repeating: 7, count: 32)))
        func one(_ sender: String, _ i: Int) -> HeldGames.Held {
            .init(message: ImMessage.make(type: .room, from: sender, to: roomId, contentType: .game).named(),
                  dockId: "d\(i)", storedAt: Int64(i))
        }
        for i in 0..<HeldGames.maxPerSender { XCTAssertTrue(try held.hold(one("x", i), in: room)) }
        XCTAssertFalse(try held.hold(one("x", 999), in: room))
        XCTAssertTrue(try held.hold(one("y", 999), in: room))
        held.retry(in: room, now: HeldGames.keepMs + 500) { _ in false }
        XCTAssertEqual(held.held(in: room).map(\.dockId), ["d999"])
    }

    func testNoTurnIsCountedForTheSquareOnScreen() async throws {
        let a = try await session(0xA1), b = try await session(0xB2)
        try await join([a, b])
        let id = GameContent.newGameId(challenger: a.liveFid)
        try await play(GameContent.challenge(.gomoku, id, clock: .live), by: a, seenBy: [a, b])
        try await play(GameContent.accept(.gomoku, id), by: b, seenBy: [a, b])
        a.gameBoard.activeChat = square
        try await play(GameContent.move(.gomoku, id, moves: "hh"), by: b, seenBy: [a, b])
        XCTAssertEqual(a.gamesAwaitingMe().count, 1)
        XCTAssertEqual(try a.conversations.get(id: conversationId)?.unreadCount ?? 0, 0)
    }

    /// GAME_SPEC §4: only the Square's own DOCK gives a game message its time,
    /// and a copy elsewhere must not make the real one look like a replay.
    func testACopyOnAnotherDockIsDroppedAndDoesNotBlockTheRealOne() async throws {
        let a = try await session(0xA1), b = try await session(0xB2)
        try await join([a, b])
        let id = GameContent.newGameId(challenger: a.liveFid)
        try await play(GameContent.challenge(.gomoku, id, clock: .live), by: a, seenBy: [])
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
        XCTAssertNil(b.gameBoard.game(id, in: square))
        network.hide(squareDock, false)
        try await collect(b)
        XCTAssertEqual(b.gameBoard.game(id, in: square)?.status, .open)
    }

    func testAStrangersMessagesDoNotCount() async throws {
        let a = try await session(0xA1), b = try await session(0xB2), stranger = try await session(0xD4)
        // The stranger's own copy lists them; the chain and everyone else do not.
        try await join([stranger], members: [a, b, stranger])
        try await join([a, b])
        XCTAssertFalse(b.canPlayGames(in: GameChat(.square, "0" + squareId.dropFirst())), "a Square it is not in")
        let id = GameContent.newGameId(challenger: a.liveFid)
        network.squares[squareId] = [a.liveFid, b.liveFid]
        try await play(GameContent.challenge(.gomoku, id, clock: .live), by: a, seenBy: [a, b, stranger])
        try await play(GameContent.accept(.gomoku, id), by: stranger, seenBy: [a, b])
        XCTAssertEqual(a.gameBoard.game(id, in: square)?.status, .open)
        try await play(GameContent.accept(.gomoku, id), by: b, seenBy: [a])
        XCTAssertEqual(a.gameBoard.game(id, in: square)?.first, b.liveFid)
    }

    func testOneActAtATimeUntilItReturnsOrFails() async throws {
        let a = try await session(0xA1)
        let board = a.gameBoard
        let id = GameContent.newGameId(challenger: a.liveFid)
        let accept = try XCTUnwrap(GameContent.parse(GameContent.accept(.gomoku, id)))
        XCTAssertTrue(board.sending(accept, messageId: "m1", in: square, now: 1))
        XCTAssertFalse(board.sending(accept, messageId: "m2", in: square, now: 1))
        board.failed(messageId: "other")
        XCTAssertNotNil(board.pending(id))
        XCTAssertFalse(board.isUnsent(id))
        board.failed(messageId: "m1")
        XCTAssertNil(board.pending(id))
        XCTAssertTrue(board.isUnsent(id), "and the user is told")
        _ = try board.note(.init(dockId: "d", time: 2, sender: a.liveFid, messageId: "m1", content: GameContent.accept(.gomoku, id)),
                           in: square, now: 2)
        XCTAssertFalse(board.isUnsent(id), "it had arrived after all")
        XCTAssertTrue(board.sending(accept, messageId: "m3", in: square, now: 3))
        board.failed(messageId: "m3")
        XCTAssertTrue(board.sending(accept, messageId: "m4", in: square, now: 4))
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
        let first = item(3, a, GameContent.challenge(.gomoku, one, clock: .live))
        XCTAssertEqual(try board.note(item(1, a, "nonsense"), in: square, now: 1), .ignored)
        XCTAssertEqual(try board.note(item(2, b, GameContent.challenge(.gomoku, one, clock: .live)), in: square, now: 2), .changed)
        XCTAssertNil(board.game(one, in: square), "not its own game id")
        XCTAssertEqual(try board.note(first, in: square, now: 3), .opened)
        XCTAssertEqual(try board.note(first, in: square, now: 3), .ignored)
        XCTAssertEqual(board.game(one, in: square)?.status, .open)
        _ = try board.note(item(4, a, GameContent.challenge(.gomoku, two, clock: .live)), in: square, now: 4)
        XCTAssertEqual(board.game(one, in: square)?.status, .replaced)
        XCTAssertEqual(board.game(two, in: square)?.status, .open)
    }

    func testRunningListsGamesInPlayThenOpenOnes() throws {
        let board = GameBoard(kv: try EncryptedKVStore(databasePath: baseDir.appendingPathComponent("r.db").path,
                                                       vaultKey: Data(repeating: 7, count: 32)))
        let a = "FEk41Kqjar45fLDriztUDTUkdki7mmcjWK", b = "F86zoAvNaQxEuYyvQssV5WxEzapNaiDtTW"
        let g1 = a + ".00000000000000a1", g2 = a + ".00000000000000a2", g3 = b + ".00000000000000b1"
        func note(_ t: Int64, _ sender: String, _ json: String) throws {
            _ = try board.note(.init(dockId: "d\(t)", time: t, sender: sender, messageId: "m\(t)", content: json),
                               in: square, now: t)
        }
        func ids(_ now: Int64) -> [String] { board.running(in: square, now: now).map(\.id) }
        try note(1, a, GameContent.challenge(.gomoku, g1, clock: .live))
        try note(2, b, GameContent.accept(.gomoku, g1))
        try note(3, a, GameContent.challenge(.gomoku, g2, clock: .live))
        try note(4, b, GameContent.challenge(.gomoku, g3, clock: .slow))
        XCTAssertEqual(ids(5), [g1, g3, g2])
        try note(6, a, GameContent.accept(.gomoku, g3))
        XCTAssertEqual(ids(7), [g3, g1, g2], "the latest active first")
        try note(8, b, GameContent.resign(.gomoku, g1))
        XCTAssertEqual(ids(9), [g3, g2])
        XCTAssertEqual(ids(3 + GameContent.Clock.live.acceptMs + 1), [g3], "nobody accepted in time")
    }

    /// What a later Freer adds must still show here as a card asking for an update.
    func testAGameNotKnownHereStillOpensACard() throws {
        let board = GameBoard(kv: try EncryptedKVStore(databasePath: baseDir.appendingPathComponent("u.db").path,
                                                       vaultKey: Data(repeating: 7, count: 32)))
        let a = "FEk41Kqjar45fLDriztUDTUkdki7mmcjWK", id = a + ".00000000000000a1"
        let unknown = GameContent.challenge(.gomoku, id, clock: .live).replacingOccurrences(of: "gomoku", with: "checkers")
        XCTAssertEqual(try board.note(.init(dockId: "d", time: 1, sender: a, messageId: "m", content: unknown),
                                      in: square, now: 1), .opened)
        XCTAssertEqual(board.game(id, in: square)?.status, .unsupported)
        XCTAssertTrue(board.running(in: square, now: 2).isEmpty)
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

    func payloads(_ url: String) -> [Data] {
        lock.withLock { (items[FudpUrl.normalize(url)!] ?? []).map(\.payload) }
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
