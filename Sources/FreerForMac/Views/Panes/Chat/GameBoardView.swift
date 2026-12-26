import CoreText
import SwiftUI
import FCDomain

// The board of any game, and the effect when one ends (GAME_SPEC §2). The Mac
// and iOS apps hold the same file.

/// The colours of a game, by day and by night: Android's.
enum GameColor {
    static func pick(_ day: UInt32, _ night: UInt32, _ scheme: ColorScheme) -> Color {
        let v = scheme == .dark ? night : day
        return Color(red: Double(v >> 16 & 255) / 255, green: Double(v >> 8 & 255) / 255, blue: Double(v & 255) / 255)
    }

    static func black(_ s: ColorScheme) -> Color { pick(0x1C1C1C, 0x111111, s) }
    static func white(_ s: ColorScheme) -> Color { pick(0xFAFAFA, 0xEDEDED, s) }
    static func red(_ s: ColorScheme) -> Color { pick(0xB71C1C, 0xB71C1C, s) }

    /// What a player's pieces are drawn in.
    static func of(_ side: GameContent.Side, in kind: GameKind, _ s: ColorScheme) -> Color {
        switch (kind, side) {
        case (.gomoku, .first), (.go9, .first), (.go19, .first), (.chess, .second), (.xiangqi, .second): return black(s)
        case (.gomoku, .second), (.go9, .second), (.go19, .second), (.chess, .first): return white(s)
        case (.xiangqi, .first): return red(s)
        }
    }

    static func of(_ outcome: SquareGames.Game.Outcome, _ s: ColorScheme) -> Color {
        switch outcome {
        case .won, .watched: return pick(0xC77700, 0xD98A1F, s)
        case .lost: return pick(0x546E7A, 0x78909C, s)
        case .drawn: return pick(0x1976D2, 0x4A90D9, s)
        }
    }
}

// MARK: - board

/// The board of any game after a list of moves, with the last move marked.
struct GameBoardView: View {
    let kind: GameKind
    let moves: String
    /// Seen from the second player's side; Gomoku and Go have no sides.
    var flipped = false
    /// Go: show the count with these stones dead; nil for no count.
    var dead: String? = nil
    /// The next move, drawn see-through: chosen, or on its way.
    var ghost: String? = nil
    /// Whether the ghost waits for a second tap.
    var ghostChosen = false
    /// A piece picked up, and the squares to mark.
    var selected: String? = nil
    var targets: [String] = []
    /// A point or square was tapped, named as in the game's moves.
    var onPoint: ((String) -> Void)? = nil

    @Environment(\.colorScheme) private var scheme

    var body: some View {
        let columns = kind.pieces?.files ?? kind.go?.size ?? Gomoku.size, rows = kind.pieces?.ranks ?? columns
        GeometryReader { geo in
            let cell = min(geo.size.width / CGFloat(columns), geo.size.height / CGFloat(rows))
            Canvas { context, _ in
                Drawing(view: self, columns: columns, rows: rows, cell: cell, scheme: scheme).draw(in: context)
            }
            .frame(width: cell * CGFloat(columns), height: cell * CGFloat(rows))
            .contentShape(Rectangle())
            .gesture(SpatialTapGesture().onEnded { tap in
                guard cell > 0, tap.location.x >= 0, tap.location.y >= 0 else { return }
                let c = Int(tap.location.x / cell), r = Int(tap.location.y / cell)
                guard c < columns, r < rows else { return }
                onPoint?(point(c, r, columns: columns, rows: rows))
            }, including: onPoint == nil ? .none : .all)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .aspectRatio(CGFloat(columns) / CGFloat(rows), contentMode: .fit)
        .accessibilityElement()
        .accessibilityLabel(Text("\(GameText.name(of: kind)) board, \(String(kind.rules.count(moves))) moves played"))
    }

    /// The point in a column and row as drawn, both from 0.
    private func point(_ c: Int, _ r: Int, columns: Int, rows: Int) -> String {
        if let go = kind.go { return go.point(column: c, row: r) }
        guard let pieces = kind.pieces else { return Gomoku.point(column: c, row: r) }
        return pieces.square(file: flipped ? columns - 1 - c : c, rank: flipped ? r : rows - 1 - r)
    }
}

/// One drawing of a board.
private struct Drawing {
    let view: GameBoardView
    let columns: Int, rows: Int
    let cell: CGFloat
    let scheme: ColorScheme

    private var width: CGFloat { cell * CGFloat(columns) }
    private var height: CGFloat { cell * CGFloat(rows) }
    private var line: Color { GameColor.pick(0x7A5A2E, 0x4F3A1D, scheme) }
    private var mark: Color { GameColor.pick(0xE53935, 0xD32F2F, scheme) }
    private var fine: CGFloat { max(0.5, cell / 28) }

    /// The middle of a point or square.
    private func at(_ point: String) -> CGPoint {
        let b = Array(point.utf8)
        var c = Int(b[0]) - 97, r = Int(b[1]) - 97
        if let pieces = view.kind.pieces {
            // Gomoku and Go count rows from the top, the others ranks from the first player's side.
            r = Int(b[1]) - Int(pieces.square(file: 0, rank: 0).utf8.last ?? 0)
            if view.flipped { c = columns - 1 - c } else { r = rows - 1 - r }
        }
        return CGPoint(x: (CGFloat(c) + 0.5) * cell, y: (CGFloat(r) + 0.5) * cell)
    }

    private func circle(_ c: CGPoint, _ r: CGFloat) -> Path {
        Path(ellipseIn: CGRect(x: c.x - r, y: c.y - r, width: 2 * r, height: 2 * r))
    }

    private func ring(_ point: String, in context: GraphicsContext) {
        context.stroke(circle(at(point), cell * 0.47), with: .color(mark), lineWidth: max(1.5, cell / 14))
    }

    func draw(in context: GraphicsContext) {
        context.fill(Path(roundedRect: CGRect(x: 0, y: 0, width: width, height: height), cornerRadius: cell / 4),
                     with: .color(GameColor.pick(0xE8C48A, 0xA98450, scheme)))
        switch view.kind {
        case .gomoku, .go9, .go19: drawStones(in: context)
        case .chess: drawChessBoard(in: context)
        case .xiangqi: drawXiangqiBoard(in: context)
        }
        if let position = view.kind.pieces?.position(view.moves) { drawPieces(position, in: context) }
    }

    // MARK: Gomoku and Go

    /// Stones on the crossings of a square grid.
    private func drawStones(in context: GraphicsContext) {
        let first = cell / 2, last = width - cell / 2
        var grid = Path()
        for i in 0..<columns {
            let at = first + CGFloat(i) * cell
            grid.move(to: CGPoint(x: first, y: at)); grid.addLine(to: CGPoint(x: last, y: at))
            grid.move(to: CGPoint(x: at, y: first)); grid.addLine(to: CGPoint(x: at, y: last))
        }
        context.stroke(grid, with: .color(line), lineWidth: fine)
        let edge = columns == 9 ? 2 : 3, middle = columns / 2
        for c in [edge, middle, columns - 1 - edge] {
            // Only the large Go board has a star in the middle of each side.
            for r in [edge, middle, columns - 1 - edge] where columns == 19 || (c == middle) == (r == middle) {
                let star = CGPoint(x: first + CGFloat(c) * cell, y: first + CGFloat(r) * cell)
                context.fill(circle(star, cell / 10), with: .color(line))
            }
        }

        let points = Self.points(view.moves)
        if let go = view.kind.go {
            drawGo(go, lastMove: points.last, in: context)
        } else {
            let winning = Self.points(Gomoku.winningLine(view.moves))
            for (i, point) in points.enumerated() { stone(point, first: i % 2 == 0, in: context) }
            for point in winning { ring(point, in: context) }
            if winning.isEmpty, let last = points.last { context.fill(circle(at(last), cell / 7), with: .color(mark)) }
        }
        if let ghost = view.ghost, ghost.utf8.count == 2, ghost != Go.pass || view.kind.go == nil {
            var faint = context
            faint.opacity = 0.55
            stone(ghost, first: points.count % 2 == 0, in: faint)
            if view.ghostChosen { ring(ghost, in: context) }
        }
    }

    /// The stones left on the board; with a count, the dead ones faded and a
    /// small square on each point held.
    private func drawGo(_ go: Go, lastMove: String?, in context: GraphicsContext) {
        guard let position = go.position(view.moves) else { return }
        let count = view.dead.map(position.score(dead:)), dead = Set(Self.points(view.dead ?? ""))
        for i in 0..<columns * columns {
            let point = go.point(column: i % columns, row: i / columns), isDead = dead.contains(point)
            let side = position.stone(at: point)
            if let side {
                var faded = context
                if isDead { faded.opacity = 0.35 }
                stone(point, first: side == .first, in: faded)
            }
            if let owner = count?.owner[i], side == nil || isDead { held(point, owner, in: context) }
        }
        if count == nil, let lastMove, lastMove != Go.pass {
            context.fill(circle(at(lastMove), cell / 7), with: .color(mark))
        }
    }

    private func held(_ point: String, _ side: GameContent.Side, in context: GraphicsContext) {
        let c = at(point), half = cell * 0.15
        let square = Path(CGRect(x: c.x - half, y: c.y - half, width: 2 * half, height: 2 * half))
        context.fill(square, with: .color(GameColor.of(side, in: .go9, scheme)))
        context.stroke(square, with: .color(GameColor.pick(0x6B5330, 0x3A2A14, scheme)), lineWidth: max(0.5, cell / 24))
    }

    private static func points(_ list: String) -> [String] {
        let b = Array(list.utf8)
        return stride(from: 0, to: b.count - 1, by: 2).map { String(decoding: b[$0...$0 + 1], as: UTF8.self) }
    }

    private func stone(_ point: String, first: Bool, in context: GraphicsContext) {
        let shape = circle(at(point), cell * 0.44)
        context.fill(shape, with: .color(GameColor.of(first ? .first : .second, in: .gomoku, scheme)))
        context.stroke(shape, with: .color(GameColor.pick(0x6B5330, 0x3A2A14, scheme)), lineWidth: max(0.5, cell / 24))
    }

    // MARK: the other boards

    private func drawChessBoard(in context: GraphicsContext) {
        // a1 is dark, and stays so when the board is turned.
        var dark = Path()
        for c in 0..<8 {
            for r in 0..<8 where (c + r) % 2 == 1 {
                dark.addRect(CGRect(x: CGFloat(c) * cell, y: CGFloat(r) * cell, width: cell, height: cell))
            }
        }
        var board = context
        board.clip(to: Path(roundedRect: CGRect(x: 0, y: 0, width: width, height: height), cornerRadius: cell / 4))
        board.fill(dark, with: .color(GameColor.pick(0xB98A56, 0x76552F, scheme)))
    }

    private func drawXiangqiBoard(in context: GraphicsContext) {
        func p(_ c: Int, _ r: Int) -> CGPoint { CGPoint(x: (CGFloat(c) + 0.5) * cell, y: (CGFloat(r) + 0.5) * cell) }
        var grid = Path()
        func draw(_ a: CGPoint, _ b: CGPoint) { grid.move(to: a); grid.addLine(to: b) }
        for r in 0..<10 { draw(p(0, r), p(8, r)) }
        for c in 0..<9 {
            if c == 0 || c == 8 {
                draw(p(c, 0), p(c, 9))
            } else {
                draw(p(c, 0), p(c, 4))
                draw(p(c, 5), p(c, 9))
            }
        }
        for top in [0, 7] {
            draw(p(3, top), p(5, top + 2))
            draw(p(5, top), p(3, top + 2))
        }
        context.stroke(grid, with: .color(line), lineWidth: fine)
        for (words, x) in [("楚 河", 0.28), ("漢 界", 0.72)] {
            context.draw(Text(verbatim: words).font(.system(size: cell * 0.5, design: .serif)).foregroundColor(line),
                         at: CGPoint(x: width * x, y: height / 2))
        }
    }

    // MARK: pieces

    private func drawPieces(_ position: PieceGame.Position, in context: GraphicsContext) {
        guard let game = view.kind.pieces else { return }
        let n = game.count(view.moves)
        if n > 0 {
            let last = view.moves.dropFirst(game.first(n - 1, of: view.moves).count)
            tint(String(last.prefix(2)), in: context)
            tint(String(last.dropFirst(2).prefix(2)), in: context)
        }
        if let selected = view.selected { tint(selected, in: context) }
        if position.check { ring(position.kingSquare, in: context) }

        let ghost = view.ghost.flatMap { $0.utf8.count >= 4 ? $0 : nil }
        let from = ghost.map { String($0.prefix(2)) }, to = ghost.map { String($0.dropFirst(2).prefix(2)) }
        for r in 0..<game.ranks {
            for f in 0..<game.files {
                let square = game.square(file: f, rank: r)
                guard square != to, let piece = position.piece(at: square) else { continue }
                draw(piece, on: square, opacity: square == from ? 0.28 : 1, in: context)
            }
        }
        if let ghost, let from, let to, var piece = position.piece(at: from) {
            if ghost.utf8.count > 4, let promoted = ghost.last {
                piece = piece.isUppercase ? promoted : Character(promoted.lowercased())
            }
            draw(piece, on: to, opacity: 0.67, in: context)
            if view.ghostChosen { ring(to, in: context) }
        }
        for square in view.targets {
            if position.piece(at: square) != nil {
                ring(square, in: context)
            } else {
                context.fill(circle(at(square), cell / 8), with: .color(mark))
            }
        }
    }

    private func tint(_ square: String, in context: GraphicsContext) {
        let c = at(square)
        let shape = view.kind == .chess
            ? Path(CGRect(x: c.x - cell / 2, y: c.y - cell / 2, width: cell, height: cell)) : circle(c, cell / 2)
        context.fill(shape, with: .color(mark.opacity(0.24)))
    }

    private func draw(_ piece: Character, on square: String, opacity: Double, in context: GraphicsContext) {
        let first = piece.isUppercase, c = at(square)
        let colour = GameColor.of(first ? .first : .second, in: view.kind, scheme)
        var context = context
        context.opacity = opacity
        if view.kind == .xiangqi {
            context.fill(circle(c, cell * 0.44), with: .color(GameColor.pick(0xFBEFD5, 0xE3D2AE, scheme)))
            context.stroke(circle(c, cell * 0.44), with: .color(colour), lineWidth: max(0.75, cell / 28))
            context.draw(Text(verbatim: Self.xiangqi[piece] ?? "")
                .font(.system(size: cell * 0.56, weight: .bold, design: .serif)).foregroundColor(colour), at: c)
            return
        }
        guard let shape = ChessShapes.of(piece) else { return }
        // Its foot stands on one line with the others', as in a font.
        let placed = shape.applying(CGAffineTransform(translationX: c.x, y: c.y + cell * 0.33).scaledBy(x: cell * 0.8, y: cell * 0.8))
        context.stroke(placed, with: .color(first ? GameColor.black(scheme) : GameColor.white(scheme)),
                       style: StrokeStyle(lineWidth: cell / 14, lineJoin: .round))
        context.fill(placed, with: .color(colour))
    }

    private static let xiangqi: [Character: String] = [
        "K": "帥", "A": "仕", "E": "相", "H": "傌", "R": "俥", "C": "炮", "P": "兵",
        "k": "將", "a": "士", "e": "象", "h": "馬", "r": "車", "c": "砲", "p": "卒"
    ]
}

/// The outlines of the chess pieces, from the system's symbol font: drawn as
/// text, a pawn may come out as an emoji.
private enum ChessShapes {

    /// One em high, the middle of its foot at the origin.
    static func of(_ piece: Character) -> Path? { shapes[Character(piece.uppercased())] }

    private static let shapes: [Character: Path] = {
        let font = CTFontCreateWithName("Apple Symbols" as CFString, 1000, nil)
        var out: [Character: Path] = [:]
        for (piece, symbol) in [("K", "♚"), ("Q", "♛"), ("R", "♜"), ("B", "♝"), ("N", "♞"), ("P", "♟")] as [(Character, String)] {
            var unit = Array(symbol.utf16), glyph = [CGGlyph](repeating: 0, count: 1)
            guard CTFontGetGlyphsForCharacters(font, &unit, &glyph, 1),
                  let outline = CTFontCreatePathForGlyph(font, glyph[0], nil) else { continue }
            let box = outline.boundingBoxOfPath
            // Android's pieces fill about the same part of a square.
            let high: CGFloat = piece == "P" ? 0.66 : 0.82
            let scale = high / box.height
            out[piece] = Path(outline).applying(
                CGAffineTransform(scaleX: scale, y: -scale).translatedBy(x: -box.midX, y: -box.minY)
            )
        }
        return out
    }()
}

// MARK: - the end

/// The end of a game, over its whole window: confetti for a win, a quiet grey
/// for a loss. It goes by itself, or with a tap.
struct GameResultView: View {

    let outcome: SquareGames.Game.Outcome
    let title: String
    let reason: String
    let onClose: () -> Void

    static let shown = 5.0

    @Environment(\.accessibilityReduceMotion) private var still
    @Environment(\.colorScheme) private var scheme
    @State private var since = Date()

    var body: some View {
        TimelineView(.animation(paused: still)) { timeline in
            GameResultFrame(outcome: outcome, title: title, reason: reason, scheme: scheme,
                            time: still ? 1 : timeline.date.timeIntervalSince(since), falls: !still)
        }
        .contentShape(Rectangle())
        .onTapGesture(perform: onClose)
        .accessibilityElement()
        .accessibilityLabel(Text(verbatim: title + ". " + reason))
        .accessibilityAddTraits(.isButton)
        .sensoryFeedback(outcome == .lost ? .error : .success, trigger: since)
        .task {
            // A change is what sets the vibration off.
            since = Date()
            try? await Task.sleep(for: .seconds(Self.shown))
            if !Task.isCancelled { onClose() }
        }
    }
}

/// The effect `time` seconds after it began.
struct GameResultFrame: View {

    let outcome: SquareGames.Game.Outcome
    let title: String
    let reason: String
    let scheme: ColorScheme
    let time: Double
    var falls = true

    private struct Bit { let x, speed, start, phase, size: Double }

    private static let bits: [Bit] = (0..<110).map { _ in
        func r() -> Double { .random(in: 0...1) }
        return Bit(x: r(), speed: r(), start: r(), phase: r(), size: r())
    }
    private static let colours: [Color] = [0xFFC107, 0xE53935, 0x43A047, 0x1E88E5, 0x8E24AA, 0xFF7043].map {
        GameColor.pick($0, $0, .light)
    }

    var body: some View {
        let leaving = min(1, max(0, GameResultView.shown - time) / 0.4)
        // It grows a little too large, then settles.
        let t = min(1, max(0, time) / 0.45) - 1
        ZStack {
            Color.black.opacity(outcome == .lost ? 0.75 : 0.59)
            // Behind the words, which must stay readable.
            if falls, outcome == .won || outcome == .watched { Canvas(rendersAsynchronously: false, renderer: confetti) }
            VStack(spacing: 10) {
                Text(verbatim: title).font(.system(size: 46, weight: .bold)).minimumScaleFactor(0.5).lineLimit(2)
                if !reason.isEmpty { Text(verbatim: reason).font(.system(size: 17)) }
            }
            .foregroundStyle(.white)
            .multilineTextAlignment(.center)
            .padding(.horizontal, 24)
            .padding(.vertical, 26)
            .frame(maxWidth: .infinity)
            .background(GameColor.of(outcome, scheme))
            .scaleEffect(1 + 2.7 * t * t * t + 1.7 * t * t)
        }
        .opacity(min(1, max(0, time) / 0.25, leaving))
    }

    private func confetti(_ context: inout GraphicsContext, _ size: CGSize) {
        for (i, bit) in Self.bits.enumerated() {
            let age = time - bit.start * 1.2
            let y = -20 + age * size.height * (0.28 + 0.3 * bit.speed)
            guard age > 0, y < size.height + 20 else { continue }
            let side = 6 + 6 * bit.size
            var piece = context
            piece.translateBy(x: bit.x * size.width + sin(age * 3 + bit.phase * 6) * 18, y: y)
            piece.rotate(by: .degrees(bit.phase * 360 + age * 440 * (bit.size - 0.5)))
            piece.fill(Path(CGRect(x: -side / 2, y: -side / 4, width: side, height: side / 2)),
                       with: .color(Self.colours[i % Self.colours.count]))
        }
    }
}
