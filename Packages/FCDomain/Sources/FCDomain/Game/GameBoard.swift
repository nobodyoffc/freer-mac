import Foundation
import FCStorage

/// The games of every Square this vault follows: the `GAME` messages taken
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
        public let squareId: String
        public let content: GameContent
        public let sentAt: Int64
    }

    private struct Square {
        /// By game, then by sender and message id.
        var items: [String: [String: SquareGames.Item]] = [:]
        /// Every challenge by its challenger: a newer one replaces an open one.
        var challenges: [String: [SquareGames.Item]] = [:]
        var games: [String: SquareGames.Game] = [:]
        var clock = DockClock()
    }

    private let kv: EncryptedKVStore
    private let lock = NSLock()
    private var squares: [String: Square] = [:]
    /// By game: one act of ours at a time.
    private var pendingByGame: [String: Pending] = [:]
    /// By game: the message id of our last act there, if it was given up.
    private var unsentByGame: [String: String] = [:]
    private var onScreen: String?

    public init(kv: EncryptedKVStore) {
        self.kv = kv
    }

    static func namespace(_ squareId: String) -> String { "im.games.v1.\(squareId)" }

    /// The Square whose chat or game is on screen, where nobody needs telling
    /// that it is their turn.
    public var activeSquareId: String? {
        get { locked { onScreen } }
        set { locked { onScreen = newValue } }
    }

    /// Whether `message` is the line sent beside a challenge for apps that do not know games.
    public static func isNotice(_ message: ImMessage) -> Bool {
        message.type == .square && message.contentType == .text
            && message.threadId.map(GameContent.isGameId) == true
    }

    /// Whether `item` is the challenge of a game this device has not seen.
    public func opens(_ item: SquareGames.Item, in squareId: String) -> Bool {
        guard let c = GameContent.parse(item.content), c.op == .challenge else { return false }
        return locked {
            load(squareId)
            return opens(c, item, squareId)
        }
    }

    /// Take in a `GAME` message as the Square's DOCK stored it. The caller has
    /// verified its signature and that its sender is a member.
    ///
    /// `now` is this device's clock.
    @discardableResult
    public func note(_ item: SquareGames.Item, in squareId: String, now: Int64) throws -> Noted {
        guard let c = GameContent.parse(item.content) else { return .ignored }
        return try locked {
            load(squareId)
            if squares[squareId]?.items[c.gameId]?[Self.key(item)] == nil {
                // Kept before it counts: a store that refuses leaves nothing half done.
                try kv.put(item, namespace: Self.namespace(squareId), key: Self.key(item))
            }
            squares[squareId]?.clock.arrived(item.time, now: now)
            if let mine = pendingByGame[c.gameId], mine.messageId == item.messageId {
                squares[squareId]?.clock.sent(item.time, sentAt: mine.sentAt)
                pendingByGame[c.gameId] = nil
            }
            // Given up, yet it had arrived.
            if unsentByGame[c.gameId] == item.messageId { unsentByGame[c.gameId] = nil }
            let opened = opens(c, item, squareId)
            guard add(c, item, squareId) else { return .ignored }
            return opened ? .opened : .changed
        }
    }

    /// The game as its messages have it, or nil when its challenge is not known.
    public func game(_ gameId: String, in squareId: String) -> SquareGames.Game? {
        locked {
            load(squareId)
            return work(gameId, squareId)
        }
    }

    /// The games of a Square that wait for `fid` to move.
    public func awaiting(_ fid: String, in squareId: String, now: Int64) -> [SquareGames.Game] {
        locked {
            load(squareId)
            guard let square = squares[squareId] else { return [] }
            let dockNow = square.clock.at(now)
            return square.items.keys.sorted().compactMap { id in
                guard pendingByGame[id] == nil, let game = work(id, squareId),
                      game.toMove == fid, game.status(at: dockNow) == .playing else { return nil }
                return game
            }
        }
    }

    /// The games of a Square being played, then those waiting for a player; the latest active first.
    public func running(in squareId: String, now: Int64) -> [SquareGames.Game] {
        locked {
            load(squareId)
            guard let square = squares[squareId] else { return [] }
            let dockNow = square.clock.at(now)
            let games = square.items.keys.compactMap { work($0, squareId) }
                .sorted { ($1.lastTime, $0.id) < ($0.lastTime, $1.id) }
            return games.filter { $0.status(at: dockNow) == .playing }
                + games.filter { $0.status(at: dockNow) == .open }
        }
    }

    /// The Square's DOCK's time when this device's clock says `now`.
    public func dockTime(in squareId: String, now: Int64) -> Int64 {
        locked { squares[squareId]?.clock.at(now) ?? now }
    }

    public func forget(_ squareId: String) throws {
        try locked {
            let namespace = Self.namespace(squareId)
            try kv.write(kv.listKeys(namespace: namespace).map { .delete(namespace: namespace, key: $0) })
            squares[squareId] = nil
        }
    }

    // MARK: - ours, on the way

    /// One of ours is being sent. False when another for the same game still is.
    public func sending(_ content: GameContent, messageId: String, in squareId: String, now: Int64) -> Bool {
        locked {
            guard pendingByGame[content.gameId] == nil else { return false }
            pendingByGame[content.gameId] = Pending(
                messageId: messageId, squareId: squareId, content: content, sentAt: now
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

    private func load(_ squareId: String) {
        guard squares[squareId] == nil else { return }
        squares[squareId] = Square()
        let namespace = Self.namespace(squareId)
        for key in (try? kv.listKeys(namespace: namespace)) ?? [] {
            // One unreadable record must not take the others with it.
            guard let item = (try? kv.get(SquareGames.Item.self, namespace: namespace, key: key)) ?? nil,
                  let c = GameContent.parse(item.content) else { continue }
            _ = add(c, item, squareId)
        }
    }

    private func add(_ c: GameContent, _ item: SquareGames.Item, _ squareId: String) -> Bool {
        guard var square = squares[squareId],
              square.items[c.gameId]?[Self.key(item)] == nil else { return false }
        square.items[c.gameId, default: [:]][Self.key(item)] = item
        square.games[c.gameId] = nil
        let challenger = GameContent.challenger(of: c.gameId)
        if c.op == .challenge, item.sender == challenger {
            square.challenges[challenger, default: []].append(item)
            square.games = square.games.filter { GameContent.challenger(of: $0.key) != challenger }
        }
        squares[squareId] = square
        return true
    }

    private func opens(_ c: GameContent, _ item: SquareGames.Item, _ squareId: String) -> Bool {
        let challenger = GameContent.challenger(of: c.gameId)
        guard c.op == .challenge, item.sender == challenger else { return false }
        return !(squares[squareId]?.challenges[challenger] ?? []).contains {
            GameContent.parse($0.content)?.gameId == c.gameId
        }
    }

    private func work(_ gameId: String, _ squareId: String) -> SquareGames.Game? {
        guard let square = squares[squareId] else { return nil }
        if let known = square.games[gameId] { return known }
        guard var all = square.items[gameId] else { return nil }
        // Only the challenger's other challenges can touch this game: they replace it while it is open.
        for item in square.challenges[GameContent.challenger(of: gameId)] ?? [] { all[Self.key(item)] = item }
        let game = SquareGames.replay(Array(all.values)).first { $0.id == gameId }
        if let game { squares[squareId]?.games[gameId] = game }
        return game
    }

    private static func key(_ item: SquareGames.Item) -> String { item.sender + "|" + item.messageId }
}
