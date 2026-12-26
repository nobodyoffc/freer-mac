import Foundation

/// A piece as FEN writes it: a letter, upper case for the first player; 0 is no piece.
typealias Piece = UInt8

@inline(__always) func piece(_ c: Unicode.Scalar) -> Piece { UInt8(ascii: c) }

/// What Chess and Xiangqi share: pieces that move from square to square, a
/// king that may not be left in check, repetition and the limits on a long
/// game. Twin of Android's `PieceGame`; the two share `gameRules.json`.
///
/// A move is the square it leaves and the square it reaches, two characters
/// each: the file from `a`, counted from the first player's left, and the rank
/// as a digit, counted from the first player's side. Chess adds a letter for a
/// promotion.
public class PieceGame: BoardGame, @unchecked Sendable {

    /// A game this long is drawn, so that a list always fits in a message.
    static let mostMoves = 800
    private static let keptPositions = 64

    public let files: Int, ranks: Int
    /// The digit of the first rank.
    let firstRank: UInt8
    /// Moves by either player without progress that make a draw.
    let noProgress: Int

    /// Lists read lately, so that a list one move longer is not played from
    /// the start again. Guarded by `lock`, like `uses`.
    private var recent: [[UInt8]: (position: Position, used: Int)] = [:]
    private var uses = 0
    private let lock = NSLock()

    init(files: Int, ranks: Int, firstRank: UInt8, noProgress: Int) {
        self.files = files
        self.ranks = ranks
        self.firstRank = firstRank
        self.noProgress = noProgress
    }

    /// A board after some moves. Never changed once made.
    public final class Position: @unchecked Sendable {
        let game: PieceGame
        let board: [Piece]
        let firstToMove: Bool
        /// Chess: castling still allowed, `K Q k q`; and the square passed by a pawn's double step, or -1.
        let castling: [UInt8]
        let passed: Int
        let count: Int, sinceProgress: Int
        /// Whether the player to move is in check.
        public let check: Bool
        /// Nil at the start and after progress, which no position from before can follow.
        private let before: Position?
        private let lock = NSLock()
        private var judged: BoardResult??

        init(_ game: PieceGame, _ board: [Piece], firstToMove: Bool, castling: [UInt8] = [], passed: Int = -1,
             count: Int = 0, sinceProgress: Int = 0, before: Position? = nil) {
            self.game = game
            self.board = board
            self.firstToMove = firstToMove
            self.castling = castling
            self.count = count
            self.sinceProgress = sinceProgress
            self.before = before
            check = game.isAttacked(board, PieceGame.find(board, PieceGame.king(firstToMove)), byFirst: !firstToMove)
            // It counts only while it can be used, or the same position would look different.
            self.passed = passed >= 0 && game.canTakePassing(board, passed, first: firstToMove) ? passed : -1
        }

        /// The piece on a square as a letter, upper case for the first player; nil for none.
        public func piece(at square: String) -> Character? {
            let at = game.index(square)
            return at < 0 || board[at] == 0 ? nil : Character(Unicode.Scalar(board[at]))
        }

        /// The side to move's king, which ``check`` is about.
        public var kingSquare: String {
            game.square(PieceGame.find(board, PieceGame.king(firstToMove)))
        }

        /// Where the piece on `from` may go; empty when it is not that player's turn or the game is over.
        public func targets(from: String) -> [String] {
            let f = game.index(from)
            guard f >= 0, PieceGame.belongs(board[f], firstToMove), result == nil else { return [] }
            return board.indices.filter { game.isLegalMove(self, f, $0) }.map(game.square)
        }

        /// How the game ended here, or nil while it goes on.
        public var result: BoardResult? {
            lock.withLock {
                if let judged { return judged }
                let result = judge()
                judged = .some(result)
                return result
            }
        }

        private func judge() -> BoardResult? {
            if !hasMove { return game.stuck(self) }
            if game.cannotBeWon(board) { return BoardResult(end: .material, winner: nil) }
            if let repeated { return repeated }
            if sinceProgress >= game.noProgress { return BoardResult(end: .noProgress, winner: nil) }
            return count >= PieceGame.mostMoves ? BoardResult(end: .tooLong, winner: nil) : nil
        }

        private var hasMove: Bool {
            board.indices.contains { f in
                PieceGame.belongs(board[f], firstToMove) && board.indices.contains { game.isLegalMove(self, f, $0) }
            }
        }

        /// The third time round, or nil.
        private var repeated: BoardResult? {
            var times = 1
            // Whether every move since that player last stood here gave check.
            var first = true, second = true, firstSoFar = true, secondSoFar = true
            var p = self
            while let before = p.before {
                if p.firstToMove { secondSoFar = secondSoFar && p.check } else { firstSoFar = firstSoFar && p.check }
                if before.isSame(self) {
                    times += 1
                    first = firstSoFar
                    second = secondSoFar
                }
                p = before
            }
            return times < 3 ? nil : game.repetition(firstAlwaysChecked: first, secondAlwaysChecked: second)
        }

        private func isSame(_ p: Position) -> Bool {
            firstToMove == p.firstToMove && passed == p.passed && castling == p.castling && board == p.board
        }

        /// After one more move, or nil when it is not allowed.
        fileprivate func play(_ move: ArraySlice<UInt8>) -> Position? {
            guard move.count >= 4, result == nil else { return nil }
            let f = game.index(move.prefix(2)), t = game.index(move.dropFirst(2).prefix(2))
            guard f >= 0, t >= 0, game.isLegalMove(self, f, t) else { return nil }
            return game.move(self, f, t, suffix: Array(move.dropFirst(4)))
        }

        /// This position after a move that made `board`; `progress` forgets what came before.
        func next(_ board: [Piece], progress: Bool, castling: [UInt8] = [], passed: Int = -1) -> Position {
            Position(game, board, firstToMove: !firstToMove, castling: castling, passed: passed, count: count + 1,
                     sinceProgress: progress ? 0 : sinceProgress + 1, before: progress ? nil : self)
        }

        /// The side whose turn it is not.
        var waiting: GameContent.Side { firstToMove ? .second : .first }
    }

    // MARK: - what each game says for itself

    func start() -> Position { fatalError("Each game has its own") }

    /// Whether the piece on `f` strikes `t`, whoever stands there.
    func attacks(_ board: [Piece], _ f: Int, _ t: Int) -> Bool { fatalError("Each game has its own") }

    /// Whether the piece on `f` may go to `t`, its king's safety aside. The square is not its own side's.
    func reaches(_ p: Position, _ f: Int, _ t: Int) -> Bool { attacks(p.board, f, t) }

    /// The board after a move that ``reaches(_:_:_:)``.
    func moved(_ p: Position, _ f: Int, _ t: Int) -> [Piece] {
        var board = p.board
        board[t] = board[f]
        board[f] = 0
        return board
    }

    /// The position after a legal move, or nil when `suffix` is not what it needs.
    func move(_ p: Position, _ f: Int, _ t: Int, suffix: [UInt8]) -> Position? { fatalError("Each game has its own") }

    /// Whether a pawn may be taken on the square it passed over.
    func canTakePassing(_ board: [Piece], _ passed: Int, first: Bool) -> Bool { false }

    /// The end when the player to move has no legal move.
    func stuck(_ p: Position) -> BoardResult { fatalError("Each game has its own") }

    /// Neither player has what it takes to win.
    func cannotBeWon(_ board: [Piece]) -> Bool { fatalError("Each game has its own") }

    /// The end at the third repetition, by who gave check with every move of it.
    func repetition(firstAlwaysChecked: Bool, secondAlwaysChecked: Bool) -> BoardResult {
        BoardResult(end: .repetition, winner: nil)
    }

    /// Where the move at `at` ends in `moves`.
    func endOfMove(_ moves: [UInt8], _ at: Int) -> Int { at + 4 }

    // MARK: - shared

    /// The letter of a player's king.
    static func king(_ first: Bool) -> Piece { first ? 0x4B : 0x6B }

    @inline(__always)
    static func belongs(_ piece: Piece, _ first: Bool) -> Bool { piece != 0 && (piece < 0x61) == first }

    static func find(_ board: [Piece], _ piece: Piece) -> Int { board.firstIndex(of: piece) ?? -1 }

    final func isLegalMove(_ p: Position, _ f: Int, _ t: Int) -> Bool {
        guard f != t, Self.belongs(p.board[f], p.firstToMove), !Self.belongs(p.board[t], p.firstToMove),
              reaches(p, f, t) else { return false }
        let after = moved(p, f, t)
        return !isAttacked(after, Self.find(after, Self.king(p.firstToMove)), byFirst: !p.firstToMove)
    }

    final func isAttacked(_ board: [Piece], _ square: Int, byFirst: Bool) -> Bool {
        guard square >= 0 else { return false }
        for f in 0..<board.count where Self.belongs(board[f], byFirst) && f != square && attacks(board, f, square) {
            return true
        }
        return false
    }

    /// How many pieces stand between two squares of one line, or -1 if they share none.
    final func between(_ board: [Piece], _ f: Int, _ t: Int) -> Int {
        let df = t % files - f % files, dr = t / files - f / files
        if df != 0, dr != 0, abs(df) != abs(dr) { return -1 }
        let step = df.signum() + files * dr.signum()
        var n = 0, i = f + step
        while i != t {
            if board[i] != 0 { n += 1 }
            i += step
        }
        return n
    }

    /// The index of a square, or -1 when it is not on the board.
    final func index<S: Sequence>(_ square: S) -> Int where S.Element == UInt8 {
        var it = square.makeIterator()
        guard let a = it.next(), let b = it.next(), it.next() == nil else { return -1 }
        let f = Int(a) - 97, r = Int(b) - Int(firstRank)
        return (0..<files).contains(f) && (0..<ranks).contains(r) ? r * files + f : -1
    }

    final func index(_ square: String) -> Int { index(square.utf8) }

    /// The name of the square on a file and rank, both from 0.
    public final func square(file: Int, rank: Int) -> String {
        precondition((0..<files).contains(file) && (0..<ranks).contains(rank), "Not on the board: \(file),\(rank)")
        return String(decoding: [UInt8(97 + file), firstRank + UInt8(rank)], as: UTF8.self)
    }

    final func square(_ index: Int) -> String { square(file: index % files, rank: index / files) }

    /// A board written as in FEN: ranks from the far side, digits for empty squares.
    final func board(_ fen: String) -> [Piece] {
        var board = [Piece](repeating: 0, count: files * ranks)
        var file = 0, rank = ranks - 1
        for c in fen.utf8 {
            if c == piece("/") {
                file = 0
                rank -= 1
            } else if (piece("1")...piece("9")).contains(c) {
                file += Int(c - piece("0"))
            } else {
                board[rank * files + file] = c
                file += 1
            }
        }
        return board
    }

    /// The board after a legal list, or ""; nil when the list is not legal.
    public final func position(_ moves: String) -> Position? {
        let list = Array(moves.utf8)
        guard list.count <= Self.mostMoves * 5 else { return nil }
        return lock.withLock {
            if let known = known(list) { return known }
            var ends = [0]
            while let at = ends.last, at < list.count { ends.append(endOfMove(list, at)) }
            guard ends.last == list.count else { return nil }
            // The longest part of it that is known.
            var i = ends.count - 1
            var p: Position?
            while i > 0, p == nil {
                i -= 1
                p = known(Array(list[..<ends[i]]))
            }
            var position = p ?? start()
            while i < ends.count - 1 {
                guard let next = position.play(list[ends[i]..<ends[i + 1]]) else { return nil }
                position = next
                i += 1
            }
            keep(position, for: list)
            return position
        }
    }

    private func known(_ list: [UInt8]) -> Position? {
        guard let p = recent[list]?.position else { return nil }
        uses += 1
        recent[list]?.used = uses
        return p
    }

    private func keep(_ position: Position, for list: [UInt8]) {
        uses += 1
        recent[list] = (position, uses)
        if recent.count > Self.keptPositions, let oldest = recent.min(by: { $0.value.used < $1.value.used })?.key {
            recent[oldest] = nil
        }
    }

    public final var maxMoves: Int { Self.mostMoves }

    public final func count(_ moves: String) -> Int {
        let list = Array(moves.utf8)
        var n = 0, at = 0
        while at < list.count {
            at = endOfMove(list, at)
            n += 1
        }
        return n
    }

    public final func first(_ n: Int, of moves: String) -> String {
        let list = Array(moves.utf8)
        var at = 0
        for _ in 0..<n { at = endOfMove(list, at) }
        return String(decoding: list[..<at], as: UTF8.self)
    }

    public final func isLegal(_ moves: String) -> Bool { !moves.isEmpty && position(moves) != nil }

    public final func result(_ moves: String) -> BoardResult? { position(moves)?.result }
}
