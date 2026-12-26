import Foundation

/// The board rules of Go (GAME_SPEC §5): area scoring with 7.5 points for
/// White, no suicide, and no move may bring back an earlier position of the
/// whole board. Twin of Android's `Go`.
///
/// A move is two letters, column then row, each from `a`; `"tt"` is a pass.
/// The first time both players pass in a row the players may agree which
/// stones are dead, which ``SquareGames`` sees to. The second time ends the
/// game, and every stone on the board counts as alive.
public final class Go: BoardGame, @unchecked Sendable {

    public static let pass = "tt"
    /// White's points for moving second, in half points, so nothing is ever equal.
    public static let komiHalves = 15
    static let mostMoves = 800
    private static let keptPositions = 64
    private static let passBytes: [UInt8] = Array(pass.utf8)

    public let size: Int
    /// The points next to each point.
    private let beside: [[Int]]

    /// Lists read lately, so that a list one move longer is not played from the start again.
    private var recent: [[UInt8]: (position: Position, used: Int)] = [:]
    private var uses = 0
    private let lock = NSLock()

    init(size: Int) {
        self.size = size
        beside = (0..<size * size).map { at in
            let c = at % size, r = at / size
            return [(c + 1, r), (c - 1, r), (c, r + 1), (c, r - 1)]
                .filter { (0..<size).contains($0.0) && (0..<size).contains($0.1) }
                .map { $0.1 * size + $0.0 }
        }
    }

    /// The points each player holds.
    public struct Score: Equatable, Sendable {
        public let first: Int
        public let second: Int
        /// Whose each point is, row by row; nil where it is nobody's.
        public let owner: [GameContent.Side?]

        /// By how much the first player leads, in half points; never 0.
        public var leadHalves: Int { 2 * (first - second) - Go.komiHalves }

        public var winner: GameContent.Side { leadHalves > 0 ? .first : .second }
    }

    /// A board after some moves. Never changed once made.
    public final class Position: @unchecked Sendable {
        private let game: Go
        /// 0, 1 for the first player and 2 for the second.
        fileprivate let board: [UInt8]
        private let hash: Int
        private let count: Int
        private let before: Position?
        /// The last move was a pass that could be the first of two.
        private let passed: Bool
        /// How many times both have passed in a row.
        private let pauses: Int

        fileprivate init(_ game: Go, _ board: [UInt8], count: Int, before: Position?, passed: Bool, pauses: Int) {
            self.game = game
            self.board = board
            hash = board.hashValue
            self.count = count
            self.before = before
            self.passed = passed
            self.pauses = pauses
        }

        /// Whose stone is on a point, or nil.
        public func stone(at point: String) -> GameContent.Side? {
            game.index(point).flatMap { Go.side(board[$0]) }
        }

        /// Whether both have just passed for the first time, so that dead stones can be marked.
        public var isPause: Bool {
            guard pauses == 1, count > 1, !passed, let before else { return false }
            return before.passed && board == before.board
        }

        /// Whether the next two passes in a row end the game.
        public var isLastStage: Bool { pauses == 1 && !isPause }

        /// The point and all stones of its colour connected to it, in order; "" for an empty point.
        public func chain(_ point: String) -> String {
            guard let at = game.index(point), board[at] != 0 else { return "" }
            return game.name(game.connected(board, at).sorted())
        }

        /// Whether `dead` names whole chains, each point once and in order. "" does.
        public func isDead(_ dead: String) -> Bool {
            guard let points = game.points(dead) else { return false }
            let named = Set(points)
            return points.allSatisfy { at in
                board[at] != 0 && game.beside[at].allSatisfy { board[$0] != board[at] || named.contains($0) }
            }
        }

        /// The count with these stones taken off as dead.
        public func score(dead: String) -> Score {
            var left = board
            for at in game.points(dead) ?? [] { left[at] = 0 }
            var owner = left.map(Go.side)
            var seen = [Bool](repeating: false, count: left.count)
            for at in left.indices where left[at] == 0 && !seen[at] {
                let region = game.connected(left, at)
                var touches: UInt8 = 0
                for p in region {
                    seen[p] = true
                    for next in game.beside[p] { touches |= left[next] }
                }
                // Beside stones of one colour only.
                guard touches == 1 || touches == 2 else { continue }
                for p in region { owner[p] = Go.side(touches) }
            }
            return Score(first: owner.filter { $0 == .first }.count, second: owner.filter { $0 == .second }.count, owner: owner)
        }

        fileprivate var result: BoardResult? {
            if pauses == 2 { return BoardResult(end: .score, winner: score(dead: "").winner) }
            return count == Go.mostMoves ? BoardResult(end: .tooLong, winner: nil) : nil
        }

        /// The board after one move, or nil when it is not allowed.
        fileprivate func play(_ c: UInt8, _ r: UInt8) -> Position? {
            guard pauses < 2, count < Go.mostMoves else { return nil }
            if [c, r] == Go.passBytes {
                return Position(game, board, count: count + 1, before: self, passed: !passed, pauses: passed ? pauses + 1 : pauses)
            }
            guard let at = game.index(c, r), board[at] == 0 else { return nil }
            let own = UInt8(1 + count % 2)
            var next = board
            next[at] = own
            for n in game.beside[at] where next[n] != 0 && next[n] != own {
                let chain = game.connected(next, n)
                if !game.hasLiberty(next, chain) { for p in chain { next[p] = 0 } }
            }
            guard game.hasLiberty(next, game.connected(next, at)) else { return nil }
            let made = Position(game, next, count: count + 1, before: self, passed: false, pauses: pauses)
            var earlier: Position? = self
            while let p = earlier {
                if p.hash == made.hash, p.board == next { return nil }
                earlier = p.before
            }
            return made
        }
    }

    // MARK: - the board

    private func index(_ c: UInt8, _ r: UInt8) -> Int? {
        let c = Int(c) - 97, r = Int(r) - 97
        return (0..<size).contains(c) && (0..<size).contains(r) ? r * size + c : nil
    }

    private func index(_ point: String) -> Int? {
        let b = Array(point.utf8)
        return b.count == 2 ? index(b[0], b[1]) : nil
    }

    /// `column` from the left and `row` from the top, both from 0.
    public func point(column: Int, row: Int) -> String {
        String(decoding: [UInt8(97 + column), UInt8(97 + row)], as: UTF8.self)
    }

    private func name(_ points: [Int]) -> String {
        points.map { point(column: $0 % size, row: $0 / size) }.joined()
    }

    private static func side(_ stone: UInt8) -> GameContent.Side? {
        stone == 0 ? nil : stone == 1 ? .first : .second
    }

    /// Every point like this one that can be reached from it through such points.
    private func connected(_ board: [UInt8], _ from: Int) -> [Int] {
        var isIn = [Bool](repeating: false, count: board.count)
        var found = [from]
        isIn[from] = true
        var done = 0
        while done < found.count {
            for next in beside[found[done]] where !isIn[next] && board[next] == board[from] {
                isIn[next] = true
                found.append(next)
            }
            done += 1
        }
        return found
    }

    private func hasLiberty(_ board: [UInt8], _ chain: [Int]) -> Bool {
        for p in chain { for next in beside[p] where board[next] == 0 { return true } }
        return false
    }

    /// A list of points on the board, row by row and none twice; nil when it is not one. "" is.
    private func points(_ list: String) -> [Int]? {
        let b = Array(list.utf8)
        guard b.count % 2 == 0 else { return nil }
        var out: [Int] = []
        for i in stride(from: 0, to: b.count, by: 2) {
            guard let at = index(b[i], b[i + 1]), at > out.last ?? -1 else { return nil }
            out.append(at)
        }
        return out
    }

    func isPoints(_ list: String) -> Bool { points(list) != nil }

    /// `dead` with the chain on a point added, or taken out if it was there.
    public func toggle(_ point: String, in dead: String, after moves: String) -> String {
        guard let chain = position(moves).flatMap({ points($0.chain(point)) }), let at = index(point), !chain.isEmpty
        else { return dead }
        let marked = Set(points(dead) ?? [])
        return name((marked.contains(at) ? marked.subtracting(chain) : marked.union(chain)).sorted())
    }

    // MARK: - the list

    /// The board after a legal list, or ""; nil when the list is not legal.
    public func position(_ moves: String) -> Position? {
        let list = Array(moves.utf8)
        guard list.count % 2 == 0, list.count <= 2 * Self.mostMoves else { return nil }
        lock.lock()
        defer { lock.unlock() }
        var at = list.count
        var p = known(list)
        while at > 0, p == nil {
            at -= 2
            p = known(Array(list[..<at]))
        }
        var position = p ?? Position(self, [UInt8](repeating: 0, count: size * size), count: 0, before: nil, passed: false, pauses: 0)
        guard at < list.count || p == nil else { return position }
        while at < list.count {
            guard let next = position.play(list[at], list[at + 1]) else { return nil }
            position = next
            at += 2
        }
        uses += 1
        recent[list] = (position, uses)
        if recent.count > Self.keptPositions, let oldest = recent.min(by: { $0.value.used < $1.value.used })?.key {
            recent[oldest] = nil
        }
        return position
    }

    private func known(_ list: [UInt8]) -> Position? {
        guard let p = recent[list]?.position else { return nil }
        uses += 1
        recent[list]?.used = uses
        return p
    }

    public var maxMoves: Int { Self.mostMoves }

    public func count(_ moves: String) -> Int { moves.utf8.count / 2 }

    public func first(_ n: Int, of moves: String) -> String { String(moves.prefix(2 * n)) }

    public func isLegal(_ moves: String) -> Bool { !moves.isEmpty && position(moves) != nil }

    public func result(_ moves: String) -> BoardResult? { position(moves)?.result }
}
