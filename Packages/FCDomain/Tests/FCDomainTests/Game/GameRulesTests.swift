import XCTest
@testable import FCDomain

/// Chess and Xiangqi against gameRules.json, the same file Android's
/// `GameRulesTest` reads: the published numbers of move sequences from known
/// positions, and whole games with how they end.
final class GameRulesTests: XCTestCase {

    private struct File: Decodable {
        struct Perft: Decodable { let game: String, board: String, first: Bool, castling: String?, counts: [Int] }
        struct Playout: Decodable { let game: String, moves: String, legal: Int, end: String, winner: String? }
        let perft: [Perft], playouts: [Playout]
    }

    private static func file() throws -> File {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "gameRules", withExtension: "json"))
        return try JSONDecoder().decode(File.self, from: Data(contentsOf: url))
    }

    /// An unoptimised build takes minutes over the deepest counts; `swift test -c release` does them all.
    #if DEBUG
    private static let most = 10_000
    #else
    private static let most = Int.max
    #endif

    func testCountsOfMoveSequences() throws {
        let cases = try Self.file().perft
        XCTAssertEqual(cases.count, 18)
        for c in cases {
            let kind = try XCTUnwrap(GameKind(rawValue: c.game)), game = try XCTUnwrap(kind.pieces)
            let p = (game as? Chess)?.position(fen: c.board, whiteToMove: c.first, castling: c.castling ?? "")
                ?? (game as? Xiangqi)?.position(fen: c.board, redToMove: c.first)
            for (i, count) in c.counts.enumerated() where count <= Self.most {
                XCTAssertEqual(sequences(game, try XCTUnwrap(p), i + 1), count, "\(c.game) \(c.board) depth \(i + 1)")
            }
        }
    }

    /// Draws by the board aside: the published counts go on past them.
    private func sequences(_ game: PieceGame, _ p: PieceGame.Position, _ depth: Int) -> Int {
        var n = 0
        for f in p.board.indices where PieceGame.belongs(p.board[f], p.firstToMove) {
            for t in p.board.indices where game.isLegalMove(p, f, t) {
                let suffixes = game.move(p, f, t, suffix: []) == nil ? Chess.promotions.utf8.map { [$0] } : [[]]
                for suffix in suffixes {
                    guard let next = game.move(p, f, t, suffix: suffix) else { return -1 }
                    n += depth == 1 ? 1 : sequences(game, next, depth - 1)
                }
            }
        }
        return n
    }

    func testWholeGames() throws {
        let games = try Self.file().playouts
        XCTAssertEqual(games.count, 58)
        for c in games {
            let game = try XCTUnwrap(GameKind(rawValue: c.game)?.pieces)
            var legal = 0
            for i in 0..<game.count(c.moves) {
                let p = try XCTUnwrap(game.position(game.first(i, of: c.moves)), "move \(i)")
                XCTAssertNil(p.result, "over after \(i)")
                for from in p.board.indices.map(game.square) {
                    for to in p.targets(from: from) {
                        legal += (game as? Chess)?.isPromotion(p, from: from, to: to) == true ? 4 : 1
                    }
                }
            }
            XCTAssertEqual(legal, c.legal, "\(c.game) \(c.end)")
            XCTAssertTrue(game.isLegal(c.moves))
            XCTAssertEqual(game.result(c.moves)?.end.rawValue, c.end)
            XCTAssertEqual(game.result(c.moves)?.winner?.rawValue, c.winner)
            XCTAssertFalse(game.isLegal(c.moves + c.moves.prefix(4)), "nothing follows the end")
        }
    }

    func testAMoveIsReadStrictly() {
        let chess = GameKind.chess.rules, xiangqi = GameKind.xiangqi.rules
        XCTAssertTrue(chess.isLegal("e2e4"))
        for bad in ["", "e2", "e2e5", "e7e5", "e2e4e", "e2e4Q", "E2E4", "e2e4 ", "e2e2", "i1i2", "e0e1", "é2e4"] {
            XCTAssertFalse(chess.isLegal(bad), bad)
        }
        XCTAssertTrue(xiangqi.isLegal("h2e2h9g7"))
        for bad in ["h2h9h", "e0e3", "a3a5", "c0e3", "h9g7", "h2e2h2e2"] { XCTAssertFalse(xiangqi.isLegal(bad), bad) }
    }

    /// The same list read cold and move by move gives the same board.
    func testReadingAListLongerDoesNotDependOnWhatWasReadBefore() {
        let cold = Chess(), warm = Chess(), moves = "e2e4d7d5e4d5d8d5b1c3d5a5"
        for n in 1...6 { XCTAssertNotNil(warm.position(String(moves.prefix(4 * n)))) }
        XCTAssertEqual(cold.position(moves)?.board, warm.position(moves)?.board)
        XCTAssertEqual(cold.position(moves)?.castling, warm.position(moves)?.castling)
    }
}
