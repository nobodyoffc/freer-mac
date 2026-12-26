import Foundation

/// Xiangqi, Chinese chess (GAME_SPEC §5). Red is the first player, on ranks 0
/// to 4. Pieces: K general, A advisor, E elephant, H horse, R chariot, C
/// cannon, P soldier. Twin of Android's `Xiangqi`.
public final class Xiangqi: PieceGame, @unchecked Sendable {

    init() { super.init(files: 9, ranks: 10, firstRank: piece("0"), noProgress: 120) }

    override func start() -> Position {
        position(fen: "rheakaehr/9/1c5c1/p1p1p1p1p/9/9/P1P1P1P1P/1C5C1/9/RHEAKAEHR", redToMove: true)
    }

    func position(fen: String, redToMove: Bool) -> Position {
        Position(self, board(fen), firstToMove: redToMove)
    }

    private static func inPalace(_ square: Int, red: Bool) -> Bool {
        (3...5).contains(square % 9) && (red ? square / 9 <= 2 : square / 9 >= 7)
    }

    /// Whether a square is on a player's own side of the river.
    private static func isHome(_ square: Int, red: Bool) -> Bool { (square / 9 <= 4) == red }

    override func attacks(_ board: [Piece], _ f: Int, _ t: Int) -> Bool {
        let red = board[f] < 0x61
        let ff = f % 9, fr = f / 9, tf = t % 9, tr = t / 9
        let df = abs(tf - ff), dr = abs(tr - fr)
        switch board[f] {
        case piece("K"), piece("k"):
            // Two generals may not face each other on an open file.
            return Self.inPalace(t, red: red) ? df + dr == 1
                : board[t] == Self.king(!red) && df == 0 && between(board, f, t) == 0
        case piece("A"), piece("a"): return df == 1 && dr == 1 && Self.inPalace(t, red: red)
        case piece("E"), piece("e"): return df == 2 && dr == 2 && Self.isHome(t, red: red) && board[(f + t) / 2] == 0
        case piece("H"), piece("h"):
            return df * dr == 2 && board[dr == 2 ? (fr + tr) / 2 * 9 + ff : fr * 9 + (ff + tf) / 2] == 0
        case piece("R"), piece("r"): return (df == 0 || dr == 0) && between(board, f, t) == 0
        case piece("C"), piece("c"): return (df == 0 || dr == 0) && between(board, f, t) == (board[t] == 0 ? 0 : 1)
        case piece("P"), piece("p"):
            return df == 0 ? tr - fr == (red ? 1 : -1) : df == 1 && dr == 0 && !Self.isHome(f, red: red)
        default: return false
        }
    }

    override func move(_ p: Position, _ f: Int, _ t: Int, suffix: [UInt8]) -> Position? {
        suffix.isEmpty ? p.next(moved(p, f, t), progress: p.board[t] != 0) : nil
    }

    /// A player who cannot move loses, in check or not.
    override func stuck(_ p: Position) -> BoardResult {
        BoardResult(end: p.check ? .checkmate : .stalemate, winner: p.waiting)
    }

    /// Nothing left that can cross the river.
    override func cannotBeWon(_ board: [Piece]) -> Bool {
        !board.contains { "RHCPrhcp".utf8.contains($0) }
    }

    /// Only one player giving check all the way round loses; anything else, chasing too, is a draw.
    override func repetition(firstAlwaysChecked: Bool, secondAlwaysChecked: Bool) -> BoardResult {
        if firstAlwaysChecked == secondAlwaysChecked { return BoardResult(end: .repetition, winner: nil) }
        return BoardResult(end: .perpetualCheck, winner: firstAlwaysChecked ? .second : .first)
    }
}
