import Foundation
import FCStorage

/// A chat games are played in: a Square or a Room, whose one DOCK gives every
/// message its place and time (GAME_SPEC §4).
public struct GameChat: Hashable, Sendable {
    public let type: ImType
    public let id: String

    public init(_ type: ImType, _ id: String) {
        self.type = type
        self.id = id
    }

    public static func hasGames(_ type: ImType?) -> Bool { type == .square || type == .room }

    /// Names the chat's records. A Room's id is chosen by its creator, so it
    /// must never be taken for a Square's.
    var key: String { type == .square ? id : "\(type.rawValue)_\(id)" }

    public var conversationId: String { Conversation.id(type: type, targetId: id) }
}

public extension Conversation {
    /// This chat as one games are played in, or nil where there are none.
    var gameChat: GameChat? { GameChat.hasGames(type) ? GameChat(type, targetId) : nil }
}

/// The games of every Square and Room this vault follows: the `GAME` messages taken
/// in, kept on this device, and what ``SquareGames`` makes of them. The state
/// is always worked out from the messages and never stored itself. Twin of
/// Android's `GameBoard`.
public final class GameBoard: @unchecked Sendable {

    public enum Noted: Equatable, Sendable {
        /// Not valid, or known already.
        case ignored
        /// A game this device had not seen: its challenge becomes a card in the chat.
        case opened
        case changed
    }

    /// Something we sent that the DOCK has not returned yet.
    public struct Pending: Equatable, Sendable {
        public let messageId: String
        public let chat: GameChat
        public let content: GameContent
        public let sentAt: Int64
    }

    private struct Chat {
        /// By game, then by sender and message id.
        var items: [String: [String: SquareGames.Item]] = [:]
        /// Every challenge by its challenger: a newer one replaces an open one.
        var challenges: [String: [SquareGames.Item]] = [:]
        var games: [String: SquareGames.Game] = [:]
        var clock = DockClock()
    }

    private let kv: EncryptedKVStore
    private let lock = NSLock()
    private var chats: [GameChat: Chat] = [:]
    /// By game: one act of ours at a time.
    private var pendingByGame: [String: Pending] = [:]
    /// By game: the message id of our last act there, if it was given up.
    private var unsentByGame: [String: String] = [:]
    private var onScreen: GameChat?
    /// The games asked for again, each with the number of moves it stood at.
    private var filled: Set<String> = []

    public init(kv: EncryptedKVStore) {
        self.kv = kv
    }

    static func namespace(_ chat: GameChat) -> String { "im.games.v1.\(chat.key)" }

    /// The chat whose transcript or game is on screen, where nobody needs telling
    /// that it is their turn.
    public var activeChat: GameChat? {
        get { locked { onScreen } }
        set { locked { onScreen = newValue } }
    }

    /// Whether `message` is the line sent beside a challenge for apps that do not know games.
    public static func isNotice(_ message: ImMessage) -> Bool {
        GameChat.hasGames(message.type) && message.contentType == .text
            && message.threadId.map(GameContent.isGameId) == true
    }

    /// Whether `item` is the challenge of a game this device has not seen.
    public func opens(_ item: SquareGames.Item, in chat: GameChat) -> Bool {
        guard let c = GameContent.parse(item.content), c.op == .challenge else { return false }
        return locked {
            load(chat)
            return opens(c, item, chat)
        }
    }

    /// Take in a `GAME` message as its chat's DOCK stored it. The caller has
    /// verified its signature and that its sender is a member.
    ///
    /// `now` is this device's clock.
    @discardableResult
    public func note(_ item: SquareGames.Item, in chat: GameChat, now: Int64) throws -> Noted {
        guard let c = GameContent.parse(item.content) else { return .ignored }
        return try locked {
            load(chat)
            if chats[chat]?.items[c.gameId]?[Self.key(item)] == nil {
                // Kept before it counts: a store that refuses leaves nothing half done.
                try kv.put(item, namespace: Self.namespace(chat), key: Self.key(item))
            }
            chats[chat]?.clock.arrived(item.time, now: now)
            if let mine = pendingByGame[c.gameId], mine.messageId == item.messageId {
                chats[chat]?.clock.sent(item.time, sentAt: mine.sentAt)
                pendingByGame[c.gameId] = nil
            }
            // Given up, yet it had arrived.
            if unsentByGame[c.gameId] == item.messageId { unsentByGame[c.gameId] = nil }
            let opened = opens(c, item, chat)
            guard add(c, item, chat) else { return .ignored }
            return opened ? .opened : .changed
        }
    }

    /// The game as its messages have it, or nil when its challenge is not known.
    public func game(_ gameId: String, in chat: GameChat) -> SquareGames.Game? {
        locked {
            load(chat)
            return work(gameId, chat)
        }
    }

    /// Whether a game misses moves in between and its chat has not yet been
    /// fetched again for that: true once for each position and login.
    func shouldFill(_ gameId: String, in chat: GameChat) -> Bool {
        locked {
            load(chat)
            guard let game = work(gameId, chat), game.isCatchingUp else { return false }
            return filled.insert("\(chat.key)|\(gameId)|\(game.moveCount)").inserted
        }
    }

    /// The games of a chat that wait for `fid` to move.
    public func awaiting(_ fid: String, in chat: GameChat, now: Int64) -> [SquareGames.Game] {
        locked {
            load(chat)
            guard let here = chats[chat] else { return [] }
            let dockNow = here.clock.at(now)
            return here.items.keys.sorted().compactMap { id in
                guard pendingByGame[id] == nil, let game = work(id, chat),
                      game.toMove == fid, game.status(at: dockNow) == .playing else { return nil }
                return game
            }
        }
    }

    /// The games of a chat being played, then those waiting for a player; the latest active first.
    public func running(in chat: GameChat, now: Int64) -> [SquareGames.Game] {
        locked {
            load(chat)
            guard let here = chats[chat] else { return [] }
            let dockNow = here.clock.at(now)
            let games = here.items.keys.compactMap { work($0, chat) }
                .sorted { ($1.lastTime, $0.id) < ($0.lastTime, $1.id) }
            return games.filter { $0.status(at: dockNow) == .playing }
                + games.filter { $0.status(at: dockNow) == .open }
        }
    }

    /// The chat's DOCK's time when this device's clock says `now`.
    public func dockTime(in chat: GameChat, now: Int64) -> Int64 {
        locked { chats[chat]?.clock.at(now) ?? now }
    }

    public func forget(_ chat: GameChat) throws {
        try locked {
            let namespace = Self.namespace(chat)
            try kv.write(kv.listKeys(namespace: namespace).map { .delete(namespace: namespace, key: $0) })
            chats[chat] = nil
        }
    }

    // MARK: - ours, on the way

    /// One of ours is being sent. False when another for the same game still is.
    public func sending(_ content: GameContent, messageId: String, in chat: GameChat, now: Int64) -> Bool {
        locked {
            guard pendingByGame[content.gameId] == nil else { return false }
            pendingByGame[content.gameId] = Pending(
                messageId: messageId, chat: chat, content: content, sentAt: now
            )
            unsentByGame[content.gameId] = nil
            return true
        }
    }

    /// One of ours was given up.
    public func failed(messageId: String) {
        locked {
            for (gameId, pending) in pendingByGame where pending.messageId == messageId {
                pendingByGame[gameId] = nil
                unsentByGame[gameId] = messageId
            }
        }
    }

    /// Whether our last act in a game was given up, so the user must do it again.
    public func isUnsent(_ gameId: String) -> Bool {
        locked { unsentByGame[gameId] != nil }
    }

    /// What of ours is on its way for a game, or nil.
    public func pending(_ gameId: String) -> Pending? {
        locked { pendingByGame[gameId] }
    }

    // MARK: - inside, all under the lock

    private func locked<T>(_ work: () throws -> T) rethrows -> T {
        lock.lock()
        defer { lock.unlock() }
        return try work()
    }

    private func load(_ chat: GameChat) {
        guard chats[chat] == nil else { return }
        chats[chat] = Chat()
        let namespace = Self.namespace(chat)
        for key in (try? kv.listKeys(namespace: namespace)) ?? [] {
            // One unreadable record must not take the others with it.
            guard let item = (try? kv.get(SquareGames.Item.self, namespace: namespace, key: key)) ?? nil,
                  let c = GameContent.parse(item.content) else { continue }
            _ = add(c, item, chat)
        }
    }

    private func add(_ c: GameContent, _ item: SquareGames.Item, _ chat: GameChat) -> Bool {
        guard var here = chats[chat],
              here.items[c.gameId]?[Self.key(item)] == nil else { return false }
        here.items[c.gameId, default: [:]][Self.key(item)] = item
        here.games[c.gameId] = nil
        let challenger = GameContent.challenger(of: c.gameId)
        if c.op == .challenge, item.sender == challenger {
            here.challenges[challenger, default: []].append(item)
            here.games = here.games.filter { GameContent.challenger(of: $0.key) != challenger }
        }
        chats[chat] = here
        return true
    }

    private func opens(_ c: GameContent, _ item: SquareGames.Item, _ chat: GameChat) -> Bool {
        let challenger = GameContent.challenger(of: c.gameId)
        guard c.op == .challenge, item.sender == challenger else { return false }
        return !(chats[chat]?.challenges[challenger] ?? []).contains {
            GameContent.parse($0.content)?.gameId == c.gameId
        }
    }

    private func work(_ gameId: String, _ chat: GameChat) -> SquareGames.Game? {
        guard let here = chats[chat] else { return nil }
        if let known = here.games[gameId] { return known }
        guard var all = here.items[gameId] else { return nil }
        // Only the challenger's other challenges can touch this game: they replace it while it is open.
        for item in here.challenges[GameContent.challenger(of: gameId)] ?? [] { all[Self.key(item)] = item }
        let game = SquareGames.replay(Array(all.values)).first { $0.id == gameId }
        if let game { chats[chat]?.games[gameId] = game }
        return game
    }

    private static func key(_ item: SquareGames.Item) -> String { item.sender + "|" + item.messageId }
}
