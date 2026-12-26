import XCTest
@testable import FCDomain

/// The same steps as Android's `MovePickerTest`.
final class MovePickerTests: XCTestCase {

    private let a = GameVectorTests.alice, b = GameVectorTests.bob
    private var picker = MovePicker()

    /// B moves first.
    private func game(_ kind: GameKind, _ lists: [String] = []) throws -> SquareGames.Game {
        let id = a + ".00000000000000a1"
        let sent = [(a, GameContent.challenge(kind, id, clock: .slow)), (b, GameContent.accept(kind, id))]
            + lists.map { (kind.rules.count($0) % 2 == 1 ? b : a, GameContent.move(kind, id, moves: $0)) }
        return try XCTUnwrap(SquareGames.replay(sent.enumerated().map {
            .init(dockId: "d\($0)", time: Int64($0), sender: $1.0, messageId: "m\($0)", content: $1.1)
        }).first)
    }

    func testAStoneTakesTwoTaps() throws {
        let g = try game(.gomoku)
        XCTAssertEqual(picker.tap("hh", in: g, by: a, at: 9), .marked)
        XCTAssertNil(picker.chosen, "not A's turn")
        XCTAssertEqual(picker.tap("hh", in: g, by: b, at: 9), .marked)
        XCTAssertEqual(picker.tap("gg", in: g, by: b, at: 9), .marked)
        XCTAssertEqual(picker.chosen, "gg")
        XCTAssertEqual(picker.tap("gg", in: g, by: b, at: 9), .make)
        picker.keepValid(in: g, by: b, myTurn: true, at: 9)
        XCTAssertEqual(picker.chosen, "gg")
    }

    func testAStoneInGoGoesOnlyWhereItMay() throws {
        let g = try game(.go9, ["ba", "batt", "battab"])
        _ = picker.tap("aa", in: g, by: a, at: 9)
        XCTAssertNil(picker.chosen, "no liberty")
        _ = picker.tap("ba", in: g, by: a, at: 9)
        XCTAssertNil(picker.chosen, "taken")
        _ = picker.tap("cc", in: g, by: a, at: 9)
        XCTAssertEqual(picker.chosen, "cc")
        XCTAssertEqual(picker.targets(in: g), [])
        XCTAssertEqual(picker.tap("cc", in: g, by: a, at: 9), .make)
    }

    func testAPieceIsPickedThenItsSquareThenMade() throws {
        let g = try game(.chess)
        _ = picker.tap("e7", in: g, by: b, at: 9)
        XCTAssertNil(picker.picked, "not our piece")
        _ = picker.tap("a1", in: g, by: b, at: 9)
        XCTAssertNil(picker.picked, "a rook that cannot move")
        _ = picker.tap("e2", in: g, by: b, at: 9)
        XCTAssertEqual(picker.picked, "e2")
        XCTAssertEqual(Set(picker.targets(in: g)), ["e3", "e4"])
        _ = picker.tap("e4", in: g, by: b, at: 9)
        XCTAssertEqual(picker.chosen, "e2e4")
        XCTAssertEqual(picker.targets(in: g), [])
        _ = picker.tap("e3", in: g, by: b, at: 9)
        XCTAssertEqual(picker.chosen, "e2e3", "another square for the same piece")
        XCTAssertEqual(picker.tap("e3", in: g, by: b, at: 9), .make)

        _ = picker.tap("g1", in: g, by: b, at: 9)
        XCTAssertNil(picker.chosen, "another piece drops the choice")
        XCTAssertEqual(picker.picked, "g1")
        _ = picker.tap("g1", in: g, by: b, at: 9)
        XCTAssertNil(picker.picked, "the same piece puts it down")
    }

    func testAskedForAHintItShowsThePiecesThatCanMove() throws {
        let g = try game(.chess)
        XCTAssertEqual(picker.targets(in: g), [])
        picker.hint()
        XCTAssertEqual(picker.targets(in: g).count, 10, "eight pawns and two knights")
        _ = picker.tap("e2", in: g, by: b, at: 9)
        XCTAssertEqual(Set(picker.targets(in: g)), ["e3", "e4"])
        _ = picker.tap("e2", in: g, by: b, at: 9)
        XCTAssertEqual(picker.targets(in: g), [], "not again by itself")
    }

    func testAPromotionAsksForThePiece() throws {
        let moves = "e2e4a7a6e4e5d7d5e5d6a6a5d6c7a5a4"
        let g = try game(.chess, (1...8).map { String(moves.prefix(4 * $0)) })
        XCTAssertEqual(g.moves, moves)
        _ = picker.tap("c7", in: g, by: b, at: 9)
        XCTAssertEqual(picker.tap("b8", in: g, by: b, at: 9), .promote)
        XCTAssertNil(picker.chosen, "nothing yet")
        picker.promote(to: "N")
        XCTAssertEqual(picker.chosen, "c7b8N")
        XCTAssertEqual(picker.tap("b8", in: g, by: b, at: 9), .make)
        XCTAssertNotNil(g.moves(with: "c7b8N", by: b, at: 9))
    }

    func testWhatIsNoLongerPossibleIsDropped() throws {
        let g = try game(.xiangqi)
        _ = picker.tap("h2", in: g, by: b, at: 9)
        _ = picker.tap("e2", in: g, by: b, at: 9)
        picker.keepValid(in: g, by: b, myTurn: true, at: 9)
        XCTAssertEqual(picker.chosen, "h2e2")
        picker.keepValid(in: try game(.xiangqi, ["h2e2"]), by: b, myTurn: false, at: 9)
        XCTAssertEqual(picker, MovePicker())
    }
}
