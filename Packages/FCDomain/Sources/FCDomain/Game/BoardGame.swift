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
    case gomoku, chess, xiangqi, go9, go19

    private static let gomokuRules = Gomoku()
    private static let chessRules = Chess()
    private static let xiangqiRules = Xiangqi()
    private static let go9Rules = Go(size: 9)
    private static let go19Rules = Go(size: 19)

    public var rules: any BoardGame {
        if let pieces { return pieces }
        if let go { return go }
        return Self.gomokuRules
    }

    /// The rules of Go, or nil for any other game.
    public var go: Go? {
        switch self {
        case .go9: return Self.go9Rules
        case .go19: return Self.go19Rules
        case .gomoku, .chess, .xiangqi: return nil
        }
    }

    /// The rules of a game played with pieces that move, or nil.
    public var pieces: PieceGame? {
        switch self {
        case .gomoku, .go9, .go19: return nil
        case .chess: return Self.chessRules
        case .xiangqi: return Self.xiangqiRules
        }
    }
}
