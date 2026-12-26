import Foundation
import FCCore

/// Playing in a Square or a Room as this identity (GAME_SPEC), Android's games section
/// of `ImManager`.
public extension ActiveSession {

    /// A slow game can outlast the DOCK's default; without its challenge and
    /// accept nobody new could follow it.
    static let slowGameKeepDays = 30

    /// Sent beside a challenge for apps that do not know games, which hide it if they do.
    static func gameNotice(_ kind: GameKind?) -> String {
        "I opened a game of \(kind?.rawValue.capitalized ?? "Freer"). Update Freer to play or watch."
    }

    /// Whether the live FID can send to a chat now, as its chat's composer decides.
    func canTalk(in chat: GameChat) -> Bool {
        guard let conversation = (try? conversations.get(id: chat.conversationId)) ?? nil else { return false }
        return ChatGate.decide(chatGateFacts(for: conversation)).canSend
    }

    /// Whether the live FID may play in a chat: it can send there, and is no
    /// nobody, since anyone could move in a nobody's name (GAME_SPEC §2).
    func canPlayGames(in chat: GameChat) -> Bool {
        canTalk(in: chat) && !NobodyRegistry.shared.isNobody(liveFid)
    }

    /// Send a game act of ours to a chat. A challenge is filed as its card
    /// at once; anything else shows as on its way until the DOCK returns it.
    ///
    /// False when it is not valid, or another for the same game is still on its way.
    @discardableResult
    func sendGame(_ json: String, in chat: GameChat, now: Date = Date()) throws -> Bool {
        guard let c = GameContent.parse(json) else { return false }
        var message = ImMessage.make(type: chat.type, from: liveFid, to: chat.id, contentType: .game, now: now).named()
        message.content = json
        guard let id = message.id,
              gameBoard.sending(c, messageId: id, in: chat, now: Self.ms(now)) else { return false }
        let conversationId = chat.conversationId
        do {
            if c.op == .challenge {
                guard let conversation = try conversations.get(id: conversationId) else {
                    throw ChatService.Failure.noSuchConversation(conversationId)
                }
                _ = try self.chat.send(message, in: conversation, as: liveFid, now: now)
                var notice = ImMessage.text(type: chat.type, from: liveFid, to: chat.id, Self.gameNotice(c.kind), now: now).named()
                notice.threadId = c.gameId
                if (try? sealForRoom(&notice, in: chat)) != nil {
                    try? outbox.enqueue(notice, in: conversationId, now: now)
                }
            } else {
                message.unread = false
                try sealForRoom(&message, in: chat)
                try outbox.enqueue(message, in: conversationId, now: now)
            }
        } catch {
            gameBoard.failed(messageId: id)
            throw error
        }
        let courier = self.courier
        let from = liveFid
        Task { _ = try? await courier.drainOutbox(as: from) }
        return true
    }

    /// What goes to a Room is sealed with its key; a Square's is open.
    private func sealForRoom(_ message: inout ImMessage, in chat: GameChat) throws {
        if chat.type == .room { try symkeys.seal(&message, for: chat.id) }
    }

    /// The games of every Square and Room that wait for the live FID to move.
    func gamesAwaitingMe(now: Date = Date()) -> [(chat: Conversation, game: SquareGames.Game)] {
        [ImType.square, .room].flatMap { (try? conversations.visible(type: $0)) ?? [] }.flatMap { conversation in
            gameBoard.awaiting(liveFid, in: GameChat(conversation.type, conversation.targetId), now: Self.ms(now))
                .map { (conversation, $0) }
        }
    }

    /// Take in the game messages of a Room that waited for its key or its
    /// member list, if either has come.
    func retryHeldGames(inRoom roomId: String) {
        _ = gameHooks.retry(roomId)
    }

    /// A game with moves missing in between: have its chat's DOCK hand over again
    /// what it still holds, once for each position and login.
    func fillGame(_ gameId: String, in chat: GameChat) {
        guard gameBoard.game(gameId, in: chat)?.isCatchingUp == true else { return }
        let board = gameBoard, registry = dockRegistry
        Task { await Self.fill(gameId, in: chat, board, registry) }
    }

    private static func fill(_ gameId: String, in chat: GameChat, _ board: GameBoard, _ registry: DockRegistry) async {
        guard let url = await registry.dockUrl(forTarget: chat.id, type: chat.type),
              board.shouldFill(gameId, in: chat) else { return }
        SystemLog.shared.info(
            SystemSource.messages, "A game misses moves: fetching its chat again", detail: gameId.middleElided()
        )
        await registry.fetchAgain(chat.id, at: url)
    }

    /// Forget a chat's games, with its thread.
    func forgetGames(of conversation: Conversation) {
        guard let chat = conversation.gameChat else { return }
        try? gameBoard.forget(chat)
        try? heldGames.forget(chat)
    }

    /// The key versions a Room's held game messages need.
    func heldGameKeyVersions(inRoom roomId: String) -> [Int64] {
        heldGames.held(in: GameChat(.room, roomId)).compactMap(\.message.symkeyVersion)
    }

    internal static func ms(_ date: Date) -> Int64 { Int64(date.timeIntervalSince1970 * 1000) }

    internal var gameHooks: MessageCourier.GameHooks {
        let board = gameBoard
        let heldGames = self.heldGames
        let messages = self.messages
        let conversations = self.conversations
        let rooms = self.rooms
        let symkeys = self.symkeys
        let deleted = DeletedMessagesStore(kv: storage)
        let registry = dockRegistry
        let me = liveFid

        /// Open a Room's message; a Square's is open already.
        @Sendable func opened(_ message: ImMessage) -> ImMessage? {
            guard message.isSealed else { return message }
            var open = message
            guard let id = message.targetId, (try? symkeys.open(&open, for: id)) == true else { return nil }
            open.body = nil
            return open
        }

        /// What a Room's message still waits for, or nil when it can count.
        /// Only a member is worth asking for a key.
        @Sendable func wait(_ message: ImMessage, readable: Bool) throws -> MessageCourier.GameHooks.Taken? {
            guard message.type == .room, let id = message.targetId else { return nil }
            let room = try rooms.get(id: id)
            let known = message.senderId == me || room?.isMember(message.senderId) == true
                || room?.isOwner(message.senderId) == true
            guard known, readable else { return .waiting(needsKey: known) }
            return nil
        }

        @Sendable func count(_ message: ImMessage, _ dockId: String, _ storedAt: Int64) throws {
            guard let type = message.type, let targetId = message.targetId, let sender = message.senderId,
                  let id = message.id, let content = message.content else { return }
            let chat = GameChat(type, targetId)
            let item = SquareGames.Item(
                dockId: dockId, time: storedAt, sender: sender, messageId: id, content: content
            )
            let conversationId = chat.conversationId
            // The card first: if the board then refuses, the item stays on
            // the DOCK and the next pass finds the card already here.
            if !board.opens(item, in: chat) {
                // Not a new game: nothing to file.
            } else if try messages.get(messageId: id, in: conversationId) != nil {
                // Our own card, filed when it was sent.
                _ = try messages.mutate(messageId: id, in: conversationId) { $0.status = .delivered }
            } else if try !deleted.contains(id, in: conversationId) {
                var card = message
                card.status = .delivered
                card.unread = sender != me
                try messages.put(card, in: conversationId)
                try conversations.record(card, myFid: me)
            }
            let now = Self.ms(Date())
            guard try board.note(item, in: chat, now: now) == .changed, let c = GameContent.parse(content) else { return }
            if board.game(c.gameId, in: chat)?.isCatchingUp == true {
                Task { await Self.fill(c.gameId, in: chat, board, registry) }
            }
            guard sender != me, [.move, .accept, .mark, .dispute].contains(c.op),
                  let game = board.game(c.gameId, in: chat), game.toMove == me,
                  game.status(at: board.dockTime(in: chat, now: now)) == .playing,
                  board.activeChat != chat else { return }
            // Our turn, in a chat not on screen: counted on its row.
            _ = try? conversations.mutate(id: conversationId) {
                $0.unreadCount = ($0.unreadCount ?? 0) + 1
                $0.lastMessageContent = String(localized: "Your move in a game")
                $0.lastMessageSenderId = nil
                $0.lastMessageSenderName = nil
                $0.lastActiveAt = now
            }
        }

        return MessageCourier.GameHooks(
            take: { message, dockId, storedAt in
                // FIMP2: what is said in a Room is sealed. One that is not is ignored.
                if message.type == .room, !message.isSealed { return .done }
                let open = opened(message)
                if let waiting = try wait(message, readable: open != nil) {
                    let held = HeldGames.Held(message: message, dockId: dockId, storedAt: storedAt)
                    let kept = try heldGames.hold(held, in: GameChat(.room, message.targetId ?? ""))
                    return kept ? waiting : .done
                }
                if let open { try count(open, dockId, storedAt) }
                return .done
            },
            retry: { roomId in
                var needKey: [ImMessage] = []
                heldGames.retry(in: GameChat(.room, roomId), now: Self.ms(Date())) { held in
                    let open = opened(held.message)
                    if let waiting = try wait(held.message, readable: open != nil) {
                        if waiting == .waiting(needsKey: true) { needKey.append(held.message) }
                        return false
                    }
                    if let open { try count(open, held.dockId, held.storedAt) }
                    return true
                }
                return needKey
            },
            keepDays: { message in
                // Sealed by now; it is ours, so its key is here.
                guard let type = message.type, let targetId = message.targetId,
                      let c = GameContent.parse(opened(message)?.content) else { return nil }
                let clock: GameContent.Clock?
                switch c.op {
                case .challenge: clock = c.clock
                case .accept: clock = board.game(c.gameId, in: GameChat(type, targetId))?.clock
                default: clock = nil
                }
                return clock == .slow ? Self.slowGameKeepDays : nil
            },
            failed: { board.failed(messageId: $0) }
        )
    }
}
