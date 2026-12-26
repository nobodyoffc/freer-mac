import Foundation

/// Works out the games of one Square from its `GAME` messages (GAME_SPEC §4
/// and §5). There is no game server: every app runs this over the same items
/// and must reach the same result, so nothing here reads a clock, the network
/// or the order in which items happened to arrive. Twin of Android's
/// `SquareGames`; the two share `gameVectors.json`.
public enum SquareGames {

    public static let abandonedMs: Int64 = 7 * 24 * 3_600_000
    /// Held lists kept for each player of a game.
    static let maxHeld = 8

    /// One GAME message as the Square's DOCK stored it. The caller has
    /// verified its signature and that the sender is a member of the Square.
    public struct Item: Codable, Equatable, Sendable {
        public var dockId: String
        /// The DOCK's `createTime`, not the sender's timestamp.
        public var time: Int64
        /// The FID that signed the message.
        public var sender: String
        /// Unique for that sender.
        public var messageId: String
        public var content: String

        public init(dockId: String, time: Int64, sender: String, messageId: String, content: String) {
            self.dockId = dockId
            self.time = time
            self.sender = sender
            self.messageId = messageId
            self.content = content
        }
    }

    public enum Status: String, Sendable {
        /// Waiting for someone to accept.
        case open = "OPEN"
        /// Nobody accepted in time. Only ``Game/status(at:)`` returns it.
        case lapsed = "LAPSED"
        case cancelled = "CANCELLED"
        /// The challenger opened another game instead.
        case replaced = "REPLACED"
        case playing = "PLAYING"
        case ended = "ENDED"
        /// Nothing happened for a week. Only ``Game/status(at:)`` returns it.
        case abandoned = "ABANDONED"
        /// A game or rules version this app does not know.
        case unsupported = "UNSUPPORTED"
    }

    public enum End: String, Sendable {
        /// Gomoku.
        case five = "FIVE", full = "FULL"
        /// Chess and Xiangqi. In Xiangqi a stalemate is lost, and so is perpetual check.
        case checkmate = "CHECKMATE", stalemate = "STALEMATE", material = "MATERIAL", repetition = "REPETITION"
        case perpetualCheck = "PERPETUAL_CHECK", noProgress = "NO_PROGRESS", tooLong = "TOO_LONG"
        case score = "SCORE", resign = "RESIGN", timeout = "TIMEOUT", agreed = "AGREED"
    }

    /// The games of one Square, in the order they were opened. Items may come in any order.
    public static func replay(_ items: [Item]) -> [Game] {
        let ordered = items.sorted { ($0.time, $0.dockId) < ($1.time, $1.dockId) }
        var games: [Game] = []
        var index: [String: Int] = [:]
        var seen: Set<String> = []
        for item in ordered {
            // Anyone can store a signed message again: only its earliest item counts.
            guard seen.insert(item.sender + "|" + item.messageId).inserted,
                  let content = GameContent.parse(item.content) else { continue }

            guard content.op == .challenge else {
                if let i = index[content.gameId] {
                    games[i].apply(content, from: item.sender, at: item.time)
                }
                continue
            }
            guard index[content.gameId] == nil,
                  item.sender == GameContent.challenger(of: content.gameId) else { continue }
            for i in games.indices
            where games[i].challenger == item.sender && games[i].status(at: item.time) == .open {
                games[i].status = .replaced
            }
            index[content.gameId] = games.count
            games.append(Game(content, at: item.time))
        }
        return games
    }

    public struct Game: Equatable, Identifiable, Sendable {
        public let id: String
        public let challenger: String
        public let challengedAt: Int64
        /// Nil when unsupported, like ``clock`` and ``firstIs``.
        public let kind: GameKind?
        public let clock: GameContent.Clock?
        public let firstIs: GameContent.FirstIs?
        /// The only FID that may accept, or nil for anyone.
        public let to: String?

        /// The status the messages alone give; see ``status(at:)`` for what to show.
        public fileprivate(set) var status: Status
        /// The FID that moves first, nil until accepted.
        public private(set) var first: String?
        /// The FID that moves second, nil until accepted.
        public private(set) var second: String?
        /// Every move that counts so far, as ``kind`` writes them.
        public private(set) var moves = ""
        /// When the latest event of the game itself was stored: challenge, accept, move or end.
        public private(set) var lastTime: Int64
        /// Nil unless ended.
        public private(set) var end: End?
        /// FID; nil for a draw or a game not ended.
        public private(set) var winner: String?
        private var firstOffers = false
        private var secondOffers = false
        /// Whose offer was declined since the last move.
        private var firstDeclined = false
        private var secondDeclined = false
        /// Go: the dead stones marked in this position, or nil; and whether they were disputed.
        private var marked: String?
        /// Go: the two players could not agree in this position, and play goes on.
        public private(set) var isDisputed = false
        /// In the order they chose this side.
        public private(set) var firstSupporters: [String] = []
        public private(set) var secondSupporters: [String] = []

        private var heldFirst: [String] = []
        private var heldSecond: [String] = []

        fileprivate init(_ content: GameContent, at time: Int64) {
            id = content.gameId
            challenger = GameContent.challenger(of: content.gameId)
            challengedAt = time
            kind = content.kind
            clock = content.clock
            firstIs = content.first
            to = content.to
            lastTime = time
            status = content.kind != nil ? .open : .unsupported
        }

        /// Moves are known that cannot count yet, because some between are missing.
        public var isCatchingUp: Bool {
            status == .playing && !(heldFirst.isEmpty && heldSecond.isEmpty)
        }

        public func isPlayer(_ fid: String) -> Bool {
            fid == first || fid == second
        }

        public var moveCount: Int { kind?.rules.count(moves) ?? 0 }

        /// The FID whose offer of a draw stands, or nil.
        public var drawOfferedBy: String? {
            status != .playing ? nil : firstOffers ? first : secondOffers ? second : nil
        }

        /// Go: the dead stones marked and not disputed, even after the end; or nil.
        public var dead: String? { isDisputed ? nil : marked }

        /// Go: the dead stones are marked, and the other player is to agree or not.
        public var isMarked: Bool { status == .playing && dead != nil }

        /// Go: whether `fid` may mark the dead stones. They may also play on.
        public func canMark(_ fid: String, at now: Int64) -> Bool {
            status(at: now) == .playing && marked == nil && fid == toMove
                && kind?.go?.position(moves)?.isPause == true
        }

        /// Go: whether `fid` may agree to the dead stones marked, or dispute them.
        public func canJudge(_ fid: String, at now: Int64) -> Bool {
            status(at: now) == .playing && isMarked && fid == toMove
        }

        /// Whether `fid` may offer a draw, or agree to the other player's offer.
        /// Go has none: its count is never equal.
        public func canDraw(_ fid: String, at now: Int64) -> Bool {
            status(at: now) == .playing && kind?.go == nil && isPlayer(fid) && fid != drawOfferedBy
                && (drawOfferedBy != nil || !isDrawDeclined(fid))
        }

        /// Whether `fid` may decline the other player's offer, on either player's turn.
        public func canDecline(_ fid: String, at now: Int64) -> Bool {
            status(at: now) == .playing && isPlayer(fid) && drawOfferedBy != nil && fid != drawOfferedBy
        }

        /// Whether `fid`'s offer was declined in this position: it may not be repeated before a move.
        public func isDrawDeclined(_ fid: String) -> Bool {
            status == .playing && (fid == first ? firstDeclined : fid == second && secondDeclined)
        }

        /// How an ended game went for the one looking at it.
        public enum Outcome: Sendable { case won, lost, drawn, watched }

        /// Nil unless ended.
        public func outcome(for fid: String) -> Outcome? {
            guard status == .ended else { return nil }
            guard let winner else { return .drawn }
            return !isPlayer(fid) ? .watched : winner == fid ? .won : .lost
        }

        /// The FID waited for: to move, or in Go to judge the dead stones marked. Nil when nobody is.
        public var toMove: String? {
            guard status == .playing else { return nil }
            return (GameContent.Side.ofMove(moveCount) == .first) != isMarked ? first : second
        }

        /// When the wait for an accept or a move runs out, or nil when nothing is waited for.
        public var deadline: Int64? {
            guard let clock else { return nil }
            switch status {
            case .open: return challengedAt + clock.acceptMs
            case .playing: return lastTime + clock.moveMs
            default: return nil
            }
        }

        public func status(at now: Int64) -> Status {
            if status == .open, let deadline, now > deadline { return .lapsed }
            if status == .playing, now > lastTime + SquareGames.abandonedMs { return .abandoned }
            return status
        }

        public func canAccept(_ fid: String, at now: Int64) -> Bool {
            status(at: now) == .open && fid != challenger && (to == nil || to == fid)
        }

        /// The list to send for `fid` making `move`, or nil if they may not.
        public func moves(with move: String, by fid: String, at now: Int64) -> String? {
            guard let kind, status(at: now) == .playing, !isMarked, fid == toMove else { return nil }
            let list = moves + move
            return kind.rules.isLegal(list) && kind.rules.count(list) == moveCount + 1 ? list : nil
        }

        /// Whether `fid` may claim the win because the other player ran out of time.
        public func canClaim(_ fid: String, at now: Int64) -> Bool {
            guard status(at: now) == .playing, isPlayer(fid), fid != toMove, let deadline else { return false }
            return now > deadline
        }

        public func canSupport(_ fid: String, at now: Int64) -> Bool {
            status(at: now) == .playing && !isPlayer(fid)
        }

        /// Who should play first in a rematch: the loser, or second after a draw. Nil unless ended.
        public var firstInRematch: String? {
            guard status == .ended else { return nil }
            return winner == nil || winner == first ? second : first
        }

        // MARK: applying

        fileprivate mutating func apply(_ content: GameContent, from sender: String, at time: Int64) {
            // A game's id belongs to the game it was opened for.
            guard content.kind == kind else { return }
            switch content.op {
            case .challenge:
                break
            case .cancel:
                if sender == challenger, status(at: time) == .open { status = .cancelled }
            case .accept:
                guard canAccept(sender, at: time) else { return }
                first = firstIs == .accepter ? sender : challenger
                second = firstIs == .accepter ? challenger : sender
                status = .playing
                lastTime = time
            case .move:
                if status(at: time) == .playing, isPlayer(sender), let list = content.moves {
                    applyMove(list, from: sender, at: time)
                }
            case .resign:
                if status(at: time) == .playing, isPlayer(sender) {
                    finish(.resign, winner: sender == first ? second : first, at: time)
                }
            case .draw:
                guard canDraw(sender, at: time), content.n == moveCount else { return }
                if sender == first { firstOffers = true } else { secondOffers = true }
                if firstOffers, secondOffers { finish(.agreed, winner: nil, at: time) }
            case .decline:
                guard canDecline(sender, at: time), content.n == moveCount else { return }
                if firstOffers { firstDeclined = true } else { secondDeclined = true }
                firstOffers = false
                secondOffers = false
            case .mark:
                guard canMark(sender, at: time), content.n == moveCount, let dead = content.dead,
                      kind?.go?.position(moves)?.isDead(dead) == true else { return }
                marked = dead
                lastTime = time
            case .agree:
                guard canJudge(sender, at: time), content.n == moveCount, let dead,
                      let score = kind?.go?.position(moves)?.score(dead: dead) else { return }
                finish(.score, winner: score.winner == .first ? first : second, at: time)
            case .dispute:
                guard canJudge(sender, at: time), content.n == moveCount else { return }
                isDisputed = true
                lastTime = time
            case .claim:
                if canClaim(sender, at: time), content.n == moveCount {
                    finish(.timeout, winner: sender, at: time)
                }
            case .support:
                guard canSupport(sender, at: time) else { return }
                if content.side == .first {
                    secondSupporters.removeAll { $0 == sender }
                    if !firstSupporters.contains(sender) { firstSupporters.append(sender) }
                } else {
                    firstSupporters.removeAll { $0 == sender }
                    if !secondSupporters.contains(sender) { secondSupporters.append(sender) }
                }
            }
        }

        private mutating func applyMove(_ list: String, from sender: String, at time: Int64) {
            guard let rules = kind?.rules else { return }
            let byFirst = GameContent.Side.ofMove(rules.count(list) - 1) == .first
            guard sender == (byFirst ? first : second), !isPast(list),
                  !(byFirst ? heldFirst : heldSecond).contains(list) else { return }
            if byFirst {
                heldFirst = (heldFirst + [list]).suffix(SquareGames.maxHeld)
            } else {
                heldSecond = (heldSecond + [list]).suffix(SquareGames.maxHeld)
            }

            while status == .playing, let next = nextProven(rules) {
                let count = rules.count(next)
                let several = count > moveCount + 1
                let firstMoved = GameContent.Side.ofMove(count - 1) == .first
                // An offer stands until the other player moves.
                if several || firstMoved { secondOffers = false }
                if several || !firstMoved { firstOffers = false }
                firstDeclined = false
                secondDeclined = false
                marked = nil
                isDisputed = false
                moves = next
                lastTime = time
                heldFirst = heldFirst.filter { !isPast($0) }
                heldSecond = heldSecond.filter { !isPast($0) }
                if let result = rules.result(moves) {
                    finish(result.end, winner: result.winner.map { $0 == .first ? first : second } ?? nil, at: time)
                }
            }
        }

        private func isPast(_ list: String) -> Bool {
            list.utf8.count <= moves.utf8.count || !list.hasPrefix(moves)
        }

        /// A held list whose every new move is signed by the player who made
        /// it: either it adds one move, or the other player signed all of it
        /// but the last. The shortest such list, then first's, then the oldest.
        private func nextProven(_ rules: any BoardGame) -> String? {
            var best: (list: String, count: Int)?
            for (held, others) in [(heldFirst, heldSecond), (heldSecond, heldFirst)] {
                for list in held {
                    let count = rules.count(list)
                    let proven = count == moveCount + 1 || others.contains(rules.first(count - 1, of: list))
                    if proven, best.map({ count < $0.count }) ?? true { best = (list, count) }
                }
            }
            return best?.list
        }

        private mutating func finish(_ how: End, winner who: String?, at time: Int64) {
            status = .ended
            end = how
            winner = who
            lastTime = time
        }
    }
}
