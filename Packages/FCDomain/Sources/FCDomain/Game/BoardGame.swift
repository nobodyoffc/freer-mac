import Foundation

/// The rules of one game (GAME_SPEC §5). A position is its move list, a string
/// of moves written one after the other. Nothing here knows who plays, or
/// when. Twin of Android's `BoardGame`.
public protocol BoardGame: Sendable {

    /// The longest list there can be, in moves.
    var maxMoves: Int { get }

    /// How many moves a legal list, or "", has.
    func count(_ moves: String) -> Int

    /// The first `n` moves of a legal list.
    func first(_ n: Int, of moves: String) -> String

    /// Whether `moves` could be a game: at least one move, each allowed where
    /// it was made, and the game not over before the last.
    func isLegal(_ moves: String) -> Bool

    /// How the game ended with the last move of a legal list, or nil while it goes on.
    func result(_ moves: String) -> BoardResult?
}

/// How a game ended on the board, and who won: nil for a draw.
public struct BoardResult: Equatable, Sendable {
    public let end: SquareGames.End
    public let winner: GameContent.Side?
}

extension GameContent.Side {
    /// Whose move number `index` is, from 0.
    public static func ofMove(_ index: Int) -> Self { index % 2 == 0 ? .first : .second }
}

/// The games this app knows, by the name messages use.
public enum GameKind: String, CaseIterable, Sendable {
    case gomoku, chess, xiangqi

    private static let gomokuRules = Gomoku()
    private static let chessRules = Chess()
    private static let xiangqiRules = Xiangqi()

    public var rules: any BoardGame { pieces ?? Self.gomokuRules }

    /// The rules of a game played with pieces, or nil for Gomoku.
    public var pieces: PieceGame? {
        switch self {
        case .gomoku: return nil
        case .chess: return Self.chessRules
        case .xiangqi: return Self.xiangqiRules
        }
    }
}
