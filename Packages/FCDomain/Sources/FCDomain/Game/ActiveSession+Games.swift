import Foundation
import FCCore

/// Playing in a Square as this identity (GAME_SPEC), Android's games section
/// of `ImManager`.
public extension ActiveSession {

    /// A slow game can outlast the DOCK's default; without its challenge and
    /// accept nobody new could follow it.
    static let slowGameKeepDays = 30

    /// Sent beside a challenge for apps that do not know games, which hide it if they do.
    static let gameNotice = "I opened a Gomoku game. Update Freer to play or watch."

    /// Whether the live FID can send to a Square now, as its chat's composer decides.
    func canTalk(in squareId: String) -> Bool {
        let id = Conversation.id(type: .square, targetId: squareId)
        guard let square = (try? conversations.get(id: id)) ?? nil else { return false }
        return ChatGate.decide(chatGateFacts(for: square)).canSend
    }

    /// Whether the live FID may play in a Square: it can send there, and is no
    /// nobody, since anyone could move in a nobody's name (GAME_SPEC §2).
    func canPlayGames(in squareId: String) -> Bool {
        canTalk(in: squareId) && !NobodyRegistry.shared.isNobody(liveFid)
    }

    /// Send a game act of ours to a Square. A challenge is filed as its card
    /// at once; anything else shows as on its way until the DOCK returns it.
    ///
    /// False when it is not valid, or another for the same game is still on its way.
    @discardableResult
    func sendGame(_ json: String, in squareId: String, now: Date = Date()) throws -> Bool {
        guard let c = GameContent.parse(json) else { return false }
        var message = ImMessage.make(type: .square, from: liveFid, to: squareId, contentType: .game, now: now).named()
        message.content = json
        guard let id = message.id,
              gameBoard.sending(c, messageId: id, in: squareId, now: Self.ms(now)) else { return false }
        let conversationId = Conversation.id(type: .square, targetId: squareId)
        do {
            if c.op == .challenge {
                guard let conversation = try conversations.get(id: conversationId) else {
                    throw ChatService.Failure.noSuchConversation(conversationId)
                }
                _ = try chat.send(message, in: conversation, as: liveFid, now: now)
                var notice = ImMessage.text(type: .square, from: liveFid, to: squareId, Self.gameNotice, now: now).named()
                notice.threadId = c.gameId
                try? outbox.enqueue(notice, in: conversationId, now: now)
            } else {
                message.unread = false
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

    /// The games of every Square that wait for the live FID to move.
    func gamesAwaitingMe(now: Date = Date()) -> [(square: Conversation, game: SquareGames.Game)] {
        ((try? conversations.visible(type: .square)) ?? []).flatMap { square in
            gameBoard.awaiting(liveFid, in: square.targetId, now: Self.ms(now)).map { (square, $0) }
        }
    }

    internal static func ms(_ date: Date) -> Int64 { Int64(date.timeIntervalSince1970 * 1000) }

    internal var gameHooks: MessageCourier.GameHooks {
        let board = gameBoard
        let messages = self.messages
        let conversations = self.conversations
        let deleted = DeletedMessagesStore(kv: storage)
        let me = liveFid
        return MessageCourier.GameHooks(
            take: { message, dockId, storedAt in
                guard let squareId = message.targetId, let sender = message.senderId,
                      let id = message.id, let content = message.content else { return }
                let item = SquareGames.Item(
                    dockId: dockId, time: storedAt, sender: sender, messageId: id, content: content
                )
                let conversationId = Conversation.id(type: .square, targetId: squareId)
                // The card first: if the board then refuses, the item stays on
                // the DOCK and the next pass finds the card already here.
                if !board.opens(item, in: squareId) {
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
                guard try board.note(item, in: squareId, now: now) == .changed, sender != me,
                      let c = GameContent.parse(content), c.op == .move || c.op == .accept,
                      let game = board.game(c.gameId, in: squareId), game.toMove == me,
                      game.status(at: board.dockTime(in: squareId, now: now)) == .playing,
                      board.activeSquareId != squareId else { return }
                // Our turn, in a Square not on screen: counted on its row.
                _ = try? conversations.mutate(id: conversationId) {
                    $0.unreadCount = ($0.unreadCount ?? 0) + 1
                    $0.lastMessageContent = String(localized: "Your move in a game")
                    $0.lastMessageSenderId = nil
                    $0.lastMessageSenderName = nil
                    $0.lastActiveAt = now
                }
            },
            keepDays: { message in
                guard let squareId = message.targetId, let c = GameContent.parse(message.content) else { return nil }
                let clock: GameContent.Clock?
                switch c.op {
                case .challenge: clock = c.clock
                case .accept: clock = board.game(c.gameId, in: squareId)?.clock
                default: clock = nil
                }
                return clock == .slow ? Self.slowGameKeepDays : nil
            },
            failed: { board.failed(messageId: $0) }
        )
    }
}
