import Foundation

/// The content of a `GAME` message (GAME_SPEC §3): JSON with an `op`. Android's
/// `GameContent` must accept and refuse exactly the same content, or two apps
/// would show different games.
public struct GameContent: Equatable, Sendable {

    public enum Op: String, Sendable {
        case challenge = "CHALLENGE", cancel = "CANCEL", accept = "ACCEPT", move = "MOVE"
        case resign = "RESIGN", claim = "CLAIM", support = "SUPPORT"
    }

    public enum Clock: String, Sendable {
        case live = "LIVE", slow = "SLOW"

        /// How long a challenge stays open.
        public var acceptMs: Int64 { self == .live ? 10 * 60_000 : 24 * 3_600_000 }
        /// How long a player has for each move.
        public var moveMs: Int64 { self == .live ? 2 * 60_000 : 24 * 3_600_000 }
    }

    public enum Side: String, Sendable { case black = "BLACK", white = "WHITE" }

    public enum BlackIs: String, Sendable { case accepter = "ACCEPTER", challenger = "CHALLENGER" }

    public static let gomoku = "gomoku"
    public static let version = 1
    public static let maxBytes = 2048

    public let op: Op
    public let gameId: String
    /// False for a challenge to a game or rules version this app does not
    /// know; only `op` and `gameId` are then read.
    public var supported = true
    /// CHALLENGE.
    public var clock: Clock?
    /// CHALLENGE: the only FID that may accept, or nil for anyone.
    public var to: String?
    /// CHALLENGE.
    public var black: BlackIs?
    /// MOVE: the whole legal move list.
    public var moves: String?
    /// CLAIM: how many moves had been played.
    public var n: Int?
    /// SUPPORT.
    public var side: Side?

    private init(op: Op, gameId: String) {
        self.op = op
        self.gameId = gameId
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

    public static func challenge(_ gameId: String, clock: Clock, to: String? = nil, black: BlackIs? = nil) -> String {
        var wire = Wire(op: .challenge, gameId: gameId)
        wire.clock = clock.rawValue
        wire.to = to?.isEmpty == true ? nil : to
        wire.black = black?.rawValue
        return wire.json
    }

    public static func cancel(_ gameId: String) -> String { Wire(op: .cancel, gameId: gameId).json }

    public static func accept(_ gameId: String) -> String { Wire(op: .accept, gameId: gameId).json }

    /// `moves` is the whole list, ending with the new move.
    public static func move(_ gameId: String, moves: String) -> String {
        var wire = Wire(op: .move, gameId: gameId)
        wire.moves = moves
        return wire.json
    }

    public static func resign(_ gameId: String) -> String { Wire(op: .resign, gameId: gameId).json }

    public static func claim(_ gameId: String, n: Int) -> String {
        var wire = Wire(op: .claim, gameId: gameId)
        wire.n = n
        return wire.json
    }

    public static func support(_ gameId: String, side: Side) -> String {
        var wire = Wire(op: .support, gameId: gameId)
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
        var content = GameContent(op: op, gameId: head.gameId)
        guard head.game == gomoku, head.v == version else {
            content.supported = false
            return op == .challenge ? content : nil
        }
        guard let wire = try? decoder.decode(Wire.self, from: data) else { return nil }

        switch op {
        case .challenge:
            guard let clock = wire.clock.flatMap(Clock.init(rawValue:)) else { return nil }
            let black = wire.black == nil ? BlackIs.accepter : wire.black.flatMap(BlackIs.init(rawValue:))
            guard let black, wire.to != challenger(of: head.gameId) else { return nil }
            content.clock = clock
            content.black = black
            content.to = wire.to?.isEmpty == true ? nil : wire.to
        case .move:
            guard let moves = wire.moves, Gomoku.isLegal(moves) else { return nil }
            content.moves = moves
        case .claim:
            guard let n = wire.n, (0...Gomoku.maxMoves).contains(n) else { return nil }
            content.n = n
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
    private static func isGameId(_ id: String) -> Bool {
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
        var game = GameContent.gomoku
        var v = GameContent.version
        var op: String
        var gameId: String
        var clock: String?
        var to: String?
        var black: String?
        var moves: String?
        var n: Int?
        var side: String?

        init(op: Op, gameId: String) {
            self.op = op.rawValue
            self.gameId = gameId
        }

        var json: String {
            // Strings and integers only: encoding cannot fail.
            String(decoding: (try? JSONEncoder().encode(self)) ?? Data(), as: UTF8.self)
        }
    }
}
