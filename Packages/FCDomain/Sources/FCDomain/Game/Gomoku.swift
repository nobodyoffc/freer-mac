import Foundation

/// The board rules of Gomoku (GAME_SPEC §5): 15×15, black first, five or more
/// in a row wins, no forbidden moves. Twin of Android's `Gomoku`.
///
/// A position is its move list: two letters per move, column then row, each
/// `a` to `o`. `"hhihhi"` is three moves.
public struct Gomoku: BoardGame {

    public static let size = 15
    static let mostMoves = size * size

    /// Right, down, down-right, up-right: the order in which a winning line is looked for.
    private static let directions = [(1, 0), (0, 1), (1, 1), (1, -1)]

    init() {}

    public var maxMoves: Int { Self.mostMoves }

    public func count(_ moves: String) -> Int { moves.utf8.count / 2 }

    public func first(_ n: Int, of moves: String) -> String { String(moves.prefix(2 * n)) }

    public func result(_ moves: String) -> BoardResult? {
        if !Self.winningLine(moves).isEmpty { return BoardResult(end: .five, winner: .ofMove(count(moves) - 1)) }
        return count(moves) == Self.mostMoves ? BoardResult(end: .full, winner: nil) : nil
    }

    public static func point(column: Int, row: Int) -> String {
        precondition(onBoard(column, row), "Not on the board: \(column),\(row)")
        return String(decoding: [UInt8(97 + column), UInt8(97 + row)], as: UTF8.self)
    }

    /// Every point on the board and used once, and nobody had won before the last move.
    public func isLegal(_ moves: String) -> Bool {
        let bytes = Array(moves.utf8)
        guard !bytes.isEmpty, bytes.count % 2 == 0, bytes.count / 2 <= Self.mostMoves else { return false }
        var board = Self.emptyBoard
        let n = bytes.count / 2
        for i in 0..<n {
            let c = Int(bytes[2 * i]) - 97, r = Int(bytes[2 * i + 1]) - 97
            guard Self.onBoard(c, r), board[c][r] == 0 else { return false }
            board[c][r] = 1 + i % 2
            if i < n - 1, !Self.lineThrough(board, c, r).isEmpty { return false }
        }
        return true
    }

    /// The winning line made by the last move, as points in order, or "" if it
    /// did not win. All of a line longer than five is returned. `moves` must
    /// be a legal list, or "".
    public static func winningLine(_ moves: String) -> String {
        let bytes = Array(moves.utf8)
        guard !bytes.isEmpty else { return "" }
        var board = emptyBoard
        var c = 0, r = 0
        for i in 0..<(bytes.count / 2) {
            c = Int(bytes[2 * i]) - 97
            r = Int(bytes[2 * i + 1]) - 97
            board[c][r] = 1 + i % 2
        }
        return lineThrough(board, c, r)
    }

    private static var emptyBoard: [[Int]] {
        Array(repeating: Array(repeating: 0, count: size), count: size)
    }

    private static func lineThrough(_ board: [[Int]], _ c: Int, _ r: Int) -> String {
        let colour = board[c][r]
        for (dc, dr) in directions {
            var sc = c, sr = r
            while onBoard(sc - dc, sr - dr), board[sc - dc][sr - dr] == colour {
                sc -= dc
                sr -= dr
            }
            var line = ""
            while onBoard(sc, sr), board[sc][sr] == colour {
                line += point(column: sc, row: sr)
                sc += dc
                sr += dr
            }
            if line.utf8.count >= 2 * 5 { return line }
        }
        return ""
    }

    private static func onBoard(_ c: Int, _ r: Int) -> Bool {
        c >= 0 && c < size && r >= 0 && r < size
    }
}
