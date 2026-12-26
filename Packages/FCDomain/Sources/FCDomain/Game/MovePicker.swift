import Foundation

/// The taps that make a move. There is no undo, so a move is chosen first and
/// made by another tap: a point in Gomoku and Go; a piece and then its square in the
/// others. Twin of Android's `MovePicker`.
public struct MovePicker: Equatable, Sendable {

    public enum Tap: Sendable {
        /// Nothing, or only what is marked on the board changed.
        case marked
        /// Make the ``chosen`` move.
        case make
        /// A pawn's last step: ask what it becomes, then ``promote(to:)``.
        case promote
    }

    /// The move to be confirmed, or nil.
    public private(set) var chosen: String?
    /// The square of the piece picked up, or nil.
    public private(set) var picked: String?
    private var promoting: String?
    /// Whether the pieces that can move are being shown.
    private var hinting = false

    public init() {}

    public mutating func tap(_ point: String, in game: SquareGames.Game?, by me: String, at now: Int64) -> Tap {
        hinting = false
        guard let game, let kind = game.kind, game.toMove == me else { return .marked }
        guard let pieces = kind.pieces else {
            if point == chosen { return .make }
            if game.moves(with: point, by: me, at: now) != nil { chosen = point }
            return .marked
        }
        if let chosen, chosen.dropFirst(2).prefix(2) == point { return .make }
        guard let position = pieces.position(game.moves) else { return .marked }
        if let picked, position.targets(from: picked).contains(point) {
            let promotes = (pieces as? Chess)?.isPromotion(position, from: picked, to: point) == true
            chosen = promotes ? nil : picked + point
            promoting = promotes ? picked + point : nil
            return promotes ? .promote : .marked
        }
        chosen = nil
        picked = point == picked || position.targets(from: point).isEmpty ? nil : point
        return .marked
    }

    /// `piece` is one of ``Chess/promotions``.
    public mutating func promote(to piece: Character) {
        if let promoting { chosen = promoting + String(piece) }
        promoting = nil
    }

    /// Show which pieces can move, until the next tap.
    public mutating func hint() { hinting = picked == nil }

    /// The squares to mark: where the piece picked up may go, or the pieces that can move when asked for.
    public func targets(in game: SquareGames.Game?) -> [String] {
        guard chosen == nil, let game, let pieces = game.kind?.pieces,
              let position = pieces.position(game.moves) else { return [] }
        if let picked { return position.targets(from: picked) }
        guard hinting else { return [] }
        return (0..<pieces.files * pieces.ranks).map(pieces.square).filter { !position.targets(from: $0).isEmpty }
    }

    /// Drop what can no longer be played. `myTurn`: whether I may move at all.
    public mutating func keepValid(in game: SquareGames.Game?, by me: String, myTurn: Bool, at now: Int64) {
        guard myTurn, let game else { return clear() }
        if let chosen, game.moves(with: chosen, by: me, at: now) == nil { self.chosen = nil }
        if let picked, game.kind?.pieces?.position(game.moves)?.targets(from: picked).isEmpty != false { self.picked = nil }
    }

    public mutating func clear() { self = MovePicker() }
}
