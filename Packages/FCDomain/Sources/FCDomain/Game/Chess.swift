import Foundation

/// Chess (GAME_SPEC §5). White is the first player. A king castles by its own
/// two-square step, `e1g1`; a promotion adds `Q`, `R`, `B` or `N`: `e7e8Q`.
/// Twin of Android's `Chess`.
public final class Chess: PieceGame, @unchecked Sendable {

    public static let promotions = "QRBN"
    /// What a corner or a king's square takes from the castling rights when a piece leaves it or is taken there.
    private static let rights: [Int: [UInt8]] = [
        0: Array("Q".utf8), 4: Array("KQ".utf8), 7: Array("K".utf8),
        56: Array("q".utf8), 60: Array("kq".utf8), 63: Array("k".utf8)
    ]

    init() { super.init(files: 8, ranks: 8, firstRank: piece("1"), noProgress: 100) }

    override func start() -> Position {
        position(fen: "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR", whiteToMove: true, castling: "KQkq")
    }

    func position(fen: String, whiteToMove: Bool, castling: String) -> Position {
        Position(self, board(fen), firstToMove: whiteToMove, castling: Array(castling.utf8))
    }

    /// Whether this move needs a promotion letter.
    public func isPromotion(_ p: Position, from: String, to: String) -> Bool {
        let f = index(from), t = index(to)
        return f >= 0 && t >= 0 && Self.isPromotion(p.board, f, t)
    }

    private static func isPromotion(_ board: [Piece], _ f: Int, _ t: Int) -> Bool {
        board[f] == piece("P") && t / 8 == 7 || board[f] == piece("p") && t / 8 == 0
    }

    private static func isPawn(_ p: Piece) -> Bool { p == piece("P") || p == piece("p") }

    override func attacks(_ board: [Piece], _ f: Int, _ t: Int) -> Bool {
        let df = abs(t % 8 - f % 8), dr = t / 8 - f / 8
        switch board[f] {
        case piece("P"): return df == 1 && dr == 1
        case piece("p"): return df == 1 && dr == -1
        case piece("N"), piece("n"): return df * abs(dr) == 2
        case piece("K"), piece("k"): return max(df, abs(dr)) == 1
        case piece("R"), piece("r"): return (df == 0 || dr == 0) && between(board, f, t) == 0
        case piece("B"), piece("b"): return df == abs(dr) && between(board, f, t) == 0
        case piece("Q"), piece("q"): return between(board, f, t) == 0
        default: return false
        }
    }

    override func reaches(_ p: Position, _ f: Int, _ t: Int) -> Bool {
        let moving = p.board[f]
        if Self.isPawn(moving) {
            let up = moving == piece("P") ? 8 : -8
            if t == f + up { return p.board[t] == 0 }
            if t == f + 2 * up { return f / 8 == (up > 0 ? 1 : 6) && p.board[f + up] == 0 && p.board[t] == 0 }
            return attacks(p.board, f, t) && (p.board[t] != 0 || t == p.passed)
        }
        if Self.isCastling(moving, f, t) { return canCastle(p, f, t) }
        return attacks(p.board, f, t)
    }

    private static func isCastling(_ moving: Piece, _ f: Int, _ t: Int) -> Bool {
        (moving == piece("K") || moving == piece("k")) && f % 8 == 4 && abs(t - f) == 2
    }

    private func canCastle(_ p: Position, _ f: Int, _ t: Int) -> Bool {
        let kingside = t > f
        let right = p.firstToMove ? piece(kingside ? "K" : "Q") : piece(kingside ? "k" : "q")
        guard p.castling.contains(right), !p.check else { return false }
        // Where it lands is checked like every king's move.
        return between(p.board, f, kingside ? f + 3 : f - 4) == 0
            && !isAttacked(p.board, (f + t) / 2, byFirst: !p.firstToMove)
    }

    override func moved(_ p: Position, _ f: Int, _ t: Int) -> [Piece] {
        var board = p.board
        let moving = board[f]
        board[t] = moving
        board[f] = 0
        if Self.isPawn(moving), t % 8 != f % 8, p.board[t] == 0 {
            board[f / 8 * 8 + t % 8] = 0
        } else if Self.isCastling(moving, f, t) {
            let rook = t > f ? f + 3 : f - 4
            board[(f + t) / 2] = board[rook]
            board[rook] = 0
        }
        return board
    }

    override func move(_ p: Position, _ f: Int, _ t: Int, suffix: [UInt8]) -> Position? {
        var board = moved(p, f, t)
        if Self.isPromotion(p.board, f, t) {
            guard suffix.count == 1, Self.promotions.utf8.contains(suffix[0]) else { return nil }
            board[t] = p.firstToMove ? suffix[0] : suffix[0] + 0x20
        } else if !suffix.isEmpty {
            return nil
        }
        let pawn = Self.isPawn(p.board[f])
        let lost = (Self.rights[f] ?? []) + (Self.rights[t] ?? [])
        return p.next(board, progress: pawn || p.board[t] != 0, castling: p.castling.filter { !lost.contains($0) },
                      passed: pawn && abs(t - f) == 16 ? (f + t) / 2 : -1)
    }

    override func canTakePassing(_ board: [Piece], _ passed: Int, first: Bool) -> Bool {
        let pawn = piece(first ? "P" : "p")
        return board.indices.contains { f in
            guard board[f] == pawn, attacks(board, f, passed) else { return false }
            var after = board
            after[passed] = pawn
            after[f] = 0
            after[passed + (first ? -8 : 8)] = 0
            return !isAttacked(after, Self.find(after, Self.king(first)), byFirst: !first)
        }
    }

    override func stuck(_ p: Position) -> BoardResult {
        p.check ? BoardResult(end: .checkmate, winner: p.waiting) : BoardResult(end: .stalemate, winner: nil)
    }

    /// Bare kings, or with one knight, or with bishops that all stand on squares of one colour.
    override func cannotBeWon(_ board: [Piece]) -> Bool {
        var knights = 0, light = 0, dark = 0
        for (i, p) in board.enumerated() {
            switch p {
            case 0, piece("K"), piece("k"): break
            case piece("N"), piece("n"): knights += 1
            case piece("B"), piece("b"): if (i / 8 + i % 8) % 2 == 0 { dark += 1 } else { light += 1 }
            default: return false
            }
        }
        return knights == 0 ? light == 0 || dark == 0 : knights == 1 && light + dark == 0
    }

    override func endOfMove(_ moves: [UInt8], _ at: Int) -> Int {
        // Files are lower case, so an upper case letter can only be a promotion.
        at + (at + 4 < moves.count && Self.promotions.utf8.contains(moves[at + 4]) ? 5 : 4)
    }
}
