import XCTest
@testable import FCDomain

/// The Square games engine (GAME_SPEC §5) against gameVectors.json, the same
/// file Android's `GameVectorTest` reads.
final class GameVectorTests: XCTestCase {

    static let alice = "FEk41Kqjar45fLDriztUDTUkdki7mmcjWK"
    static let bob = "F86zoAvNaQxEuYyvQssV5WxEzapNaiDtTW"
    static let carol = "FTqiqAyXHnK7uDTXzMap3acvqADK4ZGzts"

    struct Vectors: Decodable { let cases: [Case] }

    struct Case: Decodable {
        struct Item: Decodable {
            let dockId: String, time: Int64, sender: String, messageId: String, content: String
        }
        let name: String, now: Int64, items: [Item], games: [Seen]
    }

    /// What the vectors say about a game.
    struct Seen: Codable, Equatable {
        let id: String, status: String, first: String?, second: String?, moves: String, lastTime: Int64
        let end: String?, winner: String?, line: String, draw: String?
        let firstSupporters: [String], secondSupporters: [String], catchingUp: Bool
        /// Go only.
        let mark: String?, toMove: String?
    }

    static func run(_ c: Case) -> [Seen] {
        SquareGames.replay(c.items.map {
            .init(dockId: $0.dockId, time: $0.time, sender: $0.sender, messageId: $0.messageId, content: $0.content)
        }).map {
            Seen(id: $0.id, status: $0.status(at: c.now).rawValue, first: $0.first, second: $0.second,
                 moves: $0.moves, lastTime: $0.lastTime, end: $0.end?.rawValue, winner: $0.winner,
                 line: $0.kind == .gomoku ? Gomoku.winningLine($0.moves) : "", draw: $0.drawOfferedBy, firstSupporters: $0.firstSupporters,
                 secondSupporters: $0.secondSupporters, catchingUp: $0.isCatchingUp,
                 mark: $0.kind?.go == nil ? nil : $0.dead, toMove: $0.kind?.go == nil ? nil : $0.toMove)
        }
    }

    func testVectors() throws {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "gameVectors", withExtension: "json"))
        let vectors = try JSONDecoder().decode(Vectors.self, from: Data(contentsOf: url))
        XCTAssertFalse(vectors.cases.isEmpty)
        for c in vectors.cases { XCTAssertEqual(Self.run(c), c.games, c.name) }
    }

    /// A whole game through the functions the app will call: what one writes, the other reads.
    func testPlaysThroughTheWriters() throws {
        let id = GameContent.newGameId(challenger: Self.alice)
        var items: [SquareGames.Item] = []
        func add(_ sender: String, _ content: String) {
            let n = items.count + 1
            items.append(.init(dockId: "d\(n)", time: Int64(n), sender: sender, messageId: "m\(n)", content: content))
        }
        func game() throws -> SquareGames.Game { try XCTUnwrap(SquareGames.replay(items).first { $0.id == id }) }

        add(Self.alice, GameContent.challenge(.gomoku, id, clock: .live))
        XCTAssertTrue(try game().canAccept(Self.bob, at: 2))
        XCTAssertFalse(try game().canAccept(Self.alice, at: 2))

        add(Self.bob, GameContent.accept(.gomoku, id))
        add(Self.carol, GameContent.support(.gomoku, id, side: .second))
        XCTAssertFalse(try game().canSupport(Self.bob, at: 5))
        XCTAssertNil(try game().moves(with: "hh", by: Self.alice, at: 5), "not white's turn")
        XCTAssertNil(try game().moves(with: "hp", by: Self.bob, at: 5), "off the board")
        let moves = try XCTUnwrap(game().moves(with: Gomoku.point(column: 7, row: 7), by: Self.bob, at: 5))
        XCTAssertEqual(moves, "hh")
        add(Self.bob, GameContent.move(.gomoku, id, moves: moves))

        XCTAssertEqual(try game().toMove, Self.alice)
        XCTAssertNil(try game().moves(with: "hh", by: Self.alice, at: 6), "occupied")
        let late = try XCTUnwrap(game().deadline) + 1
        XCTAssertTrue(try game().canClaim(Self.bob, at: late))
        XCTAssertFalse(try game().canClaim(Self.bob, at: late - 1))
        XCTAssertFalse(try game().canClaim(Self.alice, at: late))

        items.append(.init(dockId: "z", time: late, sender: Self.bob, messageId: "claim",
                           content: GameContent.claim(.gomoku, id, n: 1)))
        XCTAssertEqual(try game().end, .timeout)
        XCTAssertEqual(try game().winner, Self.bob)
        XCTAssertEqual(try game().firstInRematch, Self.alice)

        XCTAssertEqual(try game().outcome(for: Self.bob), .won)
        XCTAssertEqual(try game().outcome(for: Self.alice), .lost)
        XCTAssertEqual(try game().outcome(for: Self.carol), .watched)

        items = Array(items.prefix(2))
        add(Self.bob, GameContent.draw(.gomoku, id, n: 0))
        XCTAssertEqual(try game().drawOfferedBy, Self.bob)
        XCTAssertFalse(try game().canDraw(Self.bob, at: 5))
        XCTAssertTrue(try game().canDraw(Self.alice, at: 5))
        add(Self.alice, GameContent.draw(.gomoku, id, n: 0))
        XCTAssertEqual(try game().end, .agreed)
        XCTAssertEqual(try game().outcome(for: Self.alice), .drawn)
        XCTAssertEqual(try game().firstInRematch, Self.alice)

        let rematch = GameContent.parse(GameContent.challenge(.gomoku, 
            GameContent.newGameId(challenger: Self.bob), clock: .slow, to: Self.alice, first: .challenger))
        XCTAssertEqual(rematch?.to, Self.alice)
        XCTAssertEqual(rematch?.first, .challenger)
        XCTAssertEqual(GameContent.parse(GameContent.cancel(.gomoku, id))?.op, .cancel)
        XCTAssertEqual(GameContent.parse(GameContent.resign(.gomoku, id))?.op, .resign)
    }
}
