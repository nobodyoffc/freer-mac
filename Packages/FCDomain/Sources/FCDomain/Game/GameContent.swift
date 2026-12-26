import Foundation

/// The content of a `GAME` message (GAME_SPEC §3): JSON with an `op`. Android's
/// `GameContent` must accept and refuse exactly the same content, or two apps
/// would show different games.
public struct GameContent: Equatable, Sendable {

    public enum Op: String, Sendable {
        case challenge = "CHALLENGE", cancel = "CANCEL", accept = "ACCEPT", move = "MOVE", draw = "DRAW"
        case decline = "DECLINE", mark = "MARK", agree = "AGREE", dispute = "DISPUTE"
        case resign = "RESIGN", claim = "CLAIM", support = "SUPPORT"
    }

    public enum Clock: String, Sendable {
        case live = "LIVE", slow = "SLOW"

        /// How long a challenge stays open.
        public var acceptMs: Int64 { self == .live ? 10 * 60_000 : 24 * 3_600_000 }
        /// How long a player has for each move.
        public var moveMs: Int64 { self == .live ? 2 * 60_000 : 24 * 3_600_000 }
    }

    /// Who moves first: black in Gomoku and Go, white in Chess, red in Xiangqi.
    public enum Side: String, Sendable { case first = "FIRST", second = "SECOND" }

    public enum FirstIs: String, Sendable { case accepter = "ACCEPTER", challenger = "CHALLENGER" }

    public static let version = 1
    public static let maxBytes = 4096

    public let op: Op
    public let gameId: String
    /// Nil for a challenge to a game or rules version this app does not
    /// know; only `op` and `gameId` are then read.
    public var kind: GameKind?
    /// CHALLENGE.
    public var clock: Clock?
    /// CHALLENGE: the only FID that may accept, or nil for anyone.
    public var to: String?
    /// CHALLENGE.
    public var first: FirstIs?
    /// MOVE: the whole legal move list.
    public var moves: String?
    /// CLAIM, DRAW, DECLINE, MARK, AGREE and DISPUTE: how many moves had been played.
    public var n: Int?
    /// SUPPORT.
    public var side: Side?
    /// MARK: the dead stones, as points in order.
    public var dead: String?

    private init(op: Op, gameId: String, kind: GameKind?) {
        self.op = op
        self.gameId = gameId
        self.kind = kind
    }

    /// The FID that opened the game.
    public static func challenger(of gameId: String) -> String {
        String(gameId.prefix { $0 != "." })
    }

    public static func newGameId(challenger: String) -> String {
        var random = SystemRandomNumberGenerator()
        let hex = String(random.next(), radix: 16)
        return challenger + "." + String(repeating: "0", count: 16 - hex.count) + hex
    }

    // MARK: - writing

    public static func challenge(
        _ kind: GameKind, _ gameId: String, clock: Clock, to: String? = nil, first: FirstIs? = nil
    ) -> String {
        var wire = Wire(kind, .challenge, gameId)
        wire.clock = clock.rawValue
        wire.to = to?.isEmpty == true ? nil : to
        wire.first = first?.rawValue
        return wire.json
    }

    public static func cancel(_ kind: GameKind, _ gameId: String) -> String { Wire(kind, .cancel, gameId).json }

    public static func accept(_ kind: GameKind, _ gameId: String) -> String { Wire(kind, .accept, gameId).json }

    /// `moves` is the whole list, ending with the new move.
    public static func move(_ kind: GameKind, _ gameId: String, moves: String) -> String {
        var wire = Wire(kind, .move, gameId)
        wire.moves = moves
        return wire.json
    }

    /// Offers a draw, or agrees to the one offered.
    public static func draw(_ kind: GameKind, _ gameId: String, n: Int) -> String {
        var wire = Wire(kind, .draw, gameId)
        wire.n = n
        return wire.json
    }

    /// Turns down the draw the other player offered.
    public static func decline(_ kind: GameKind, _ gameId: String, n: Int) -> String {
        var wire = Wire(kind, .decline, gameId)
        wire.n = n
        return wire.json
    }

    /// Go: which stones are dead, now that both have passed.
    public static func mark(_ kind: GameKind, _ gameId: String, n: Int, dead: String) -> String {
        var wire = Wire(kind, .mark, gameId)
        wire.n = n
        wire.dead = dead
        return wire.json
    }

    /// Go: agrees to the dead stones the other player marked, or disputes them.
    public static func judge(_ kind: GameKind, _ gameId: String, n: Int, agree: Bool) -> String {
        var wire = Wire(kind, agree ? .agree : .dispute, gameId)
        wire.n = n
        return wire.json
    }

    public static func resign(_ kind: GameKind, _ gameId: String) -> String { Wire(kind, .resign, gameId).json }

    public static func claim(_ kind: GameKind, _ gameId: String, n: Int) -> String {
        var wire = Wire(kind, .claim, gameId)
        wire.n = n
        return wire.json
    }

    public static func support(_ kind: GameKind, _ gameId: String, side: Side) -> String {
        var wire = Wire(kind, .support, gameId)
        wire.side = side.rawValue
        return wire.json
    }

    // MARK: - reading

    /// The content of a GAME message, or nil when it must be ignored.
    public static func parse(_ json: String?) -> GameContent? {
        guard let json, isPlain(Array(json.utf8)) else { return nil }
        let data = Data(json.utf8)
        let decoder = JSONDecoder()
        // The head first: another game's or version's fields may have other types.
        guard let head = try? decoder.decode(Head.self, from: data),
              let op = Op(rawValue: head.op), isGameId(head.gameId) else { return nil }
        let known = head.v == version ? GameKind(rawValue: head.game) : nil
        var content = GameContent(op: op, gameId: head.gameId, kind: known)
        guard let kind = known else { return op == .challenge ? content : nil }
        guard let wire = try? decoder.decode(Wire.self, from: data) else { return nil }

        switch op {
        case .challenge:
            guard let clock = wire.clock.flatMap(Clock.init(rawValue:)) else { return nil }
            let first = wire.first == nil ? FirstIs.accepter : wire.first.flatMap(FirstIs.init(rawValue:))
            guard let first, wire.to != challenger(of: head.gameId) else { return nil }
            content.clock = clock
            content.first = first
            content.to = wire.to?.isEmpty == true ? nil : wire.to
        case .move:
            guard let moves = wire.moves, kind.rules.isLegal(moves) else { return nil }
            content.moves = moves
        case .claim, .draw, .decline:
            guard let n = wire.n, (0...kind.rules.maxMoves).contains(n) else { return nil }
            content.n = n
        case .mark, .agree, .dispute:
            guard let go = kind.go, let n = wire.n, (0...go.maxMoves).contains(n) else { return nil }
            content.n = n
            if op == .mark {
                guard let dead = wire.dead, go.isPoints(dead) else { return nil }
                content.dead = dead
            }
        case .support:
            guard let side = wire.side.flatMap(Side.init(rawValue:)) else { return nil }
            content.side = side
        case .cancel, .accept, .resign:
            break
        }
        return content
    }

    private static let maxDepth = 8
    private static let marks = Set("{}[],:".utf8)

    /// The JSON libraries of the two platforms disagree about JSON that is
    /// slightly wrong, so whatever they could read differently is refused here
    /// first: control characters, backslashes, trailing commas, a field name
    /// used twice, deep nesting, numbers other than whole ones from 0, and
    /// anything but an object.
    private static func isPlain(_ json: [UInt8]) -> Bool {
        func ascii(_ c: Unicode.Scalar) -> UInt8 { UInt8(ascii: c) }
        guard (2...maxBytes).contains(json.count), json.first == ascii("{"), json.last == ascii("}") else { return false }
        var names: Set<[UInt8]> = []
        var lastText: [UInt8] = []
        var textStart: Int?
        var depth = 0
        var previous: UInt8 = 0
        var next = 0
        while next < json.count {
            let i = next, b = json[i]
            next += 1
            if b < 0x20 || b == ascii("\\") { return false }
            if let start = textStart {
                guard b == ascii("\"") else { continue }
                lastText = Array(json[start..<i])
                textStart = nil
                previous = b
                continue
            }
            if b == ascii(" ") { continue }
            let mark = marks.contains(b)
            if !mark, !"{[:,".utf8.contains(previous) { return false }
            if b == ascii("\"") {
                textStart = i + 1
                continue
            }
            if !mark {
                while next < json.count, json[next] != ascii(" "), !marks.contains(json[next]) { next += 1 }
                guard isWord(json[i..<next]) else { return false }
                previous = b
                continue
            }
            let opens = b == ascii("{") || b == ascii("["), closes = b == ascii("}") || b == ascii("]")
            if b == ascii(":"), previous != ascii("\"") || !names.insert(lastText).inserted { return false }
            if closes, previous == ascii(",") { return false }
            if opens { depth += 1 } else if closes { depth -= 1 }
            if depth > maxDepth { return false }
            previous = b
        }
        return textStart == nil
    }

    /// true, false, null, or a whole number from 0 of up to 15 digits.
    private static func isWord(_ word: ArraySlice<UInt8>) -> Bool {
        if ["true", "false", "null"].contains(where: { $0.utf8.elementsEqual(word) }) { return true }
        return word.count <= 15 && word.allSatisfy("0123456789".utf8.contains)
            && (word.count == 1 || word.first != UInt8(ascii: "0"))
    }

    /// A base58 FID, a dot and 16 lowercase hex digits.
    public static func isGameId(_ id: String) -> Bool {
        let parts = id.utf8.split(separator: UInt8(ascii: "."), omittingEmptySubsequences: false)
        let base58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".utf8
        return parts.count == 2 && (1...64).contains(parts[0].count) && parts[1].count == 16
            && parts[0].allSatisfy(base58.contains)
            && parts[1].allSatisfy("0123456789abcdef".utf8.contains)
    }

    private struct Head: Decodable {
        let game: String
        let v: Int
        let op: String
        let gameId: String
    }

    private struct Wire: Codable {
        var game: String
        var v = GameContent.version
        var op: String
        var gameId: String
        var clock: String?
        var to: String?
        var first: String?
        var moves: String?
        var n: Int?
        var side: String?
        var dead: String?

        init(_ kind: GameKind, _ op: Op, _ gameId: String) {
            game = kind.rawValue
            self.op = op.rawValue
            self.gameId = gameId
        }

        var json: String {
            // Strings and integers only: encoding cannot fail.
            String(decoding: (try? JSONEncoder().encode(self)) ?? Data(), as: UTF8.self)
        }
    }
}
