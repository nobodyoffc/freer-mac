import SwiftUI
import FCDomain
import FCUI

// A Square's Gomoku games (GAME_SPEC): the board, the card in the chat and the
// game's own window. The Mac and iOS apps hold the same file; what differs is
// under `#if os(macOS)`.

/// Which game to open, and where.
struct GameRef: Identifiable, Equatable {
    let squareId: String
    let gameId: String
    var id: String { gameId }
}

// MARK: - words

/// The words of a game, the same on its card and in its window.
enum GameText {

    /// Claims are offered this long after the time ran out, so none is sent too early (GAME_SPEC §5).
    static let claimMarginMs: Int64 = 10_000

    static func title(_ game: SquareGames.Game?) -> String {
        switch game?.clock {
        case .live: return String(localized: "Gomoku · Live")
        case .slow: return String(localized: "Gomoku · Slow")
        case nil: return String(localized: "Gomoku")
        }
    }

    @MainActor
    static func name(_ fid: String?, me: String, names: ChatNameBook) -> String {
        guard let fid else { return "" }
        return fid == me ? String(localized: "You") : names.labelWithContact(for: fid)
    }

    /// What is going on, in one line. `now` is the DOCK's time.
    @MainActor
    static func status(_ game: SquareGames.Game?, me: String, now: Int64, names: ChatNameBook) -> String {
        guard let game else { return String(localized: "The start of this game is not on this device") }
        func name(_ fid: String?) -> String { Self.name(fid, me: me, names: names) }
        let left = (game.deadline ?? now) - now
        switch game.status(at: now) {
        case .open:
            if let to = game.to {
                return String(localized: "\(name(game.challenger)) challenges \(name(to)) · \(Self.left(left)) left")
            }
            return String(localized: "\(name(game.challenger)) is looking for a player · \(Self.left(left)) left")
        case .lapsed: return String(localized: "Nobody accepted in time")
        case .cancelled: return String(localized: "Challenge cancelled")
        case .replaced: return String(localized: "Replaced by a newer challenge")
        case .abandoned: return String(localized: "Abandoned: no move for a week")
        case .unsupported: return String(localized: "Update Freer to see this game")
        case .ended:
            let who = name(game.winner)
            switch game.end {
            case .five: return String(localized: "\(who) won with five in a row")
            case .resign: return String(localized: "\(who) won: the other player resigned")
            case .timeout: return String(localized: "\(who) won on time")
            case .full, nil: return String(localized: "A draw: the board is full")
            }
        case .playing:
            if game.isCatchingUp { return String(localized: "Catching up on missing moves…") }
            let mine = game.toMove == me
            if left < 0 {
                return mine
                    ? String(localized: "You are out of time. Move before your opponent claims the win.")
                    : String(localized: "\(name(game.toMove)) is out of time")
            }
            return mine
                ? String(localized: "Your move · \(Self.left(left))")
                : String(localized: "\(name(game.toMove)) to move · \(Self.left(left))")
        }
    }

    /// 1:05, 3:07:00 or "2d 4h".
    static func left(_ ms: Int64) -> String {
        let s = max(0, ms + 999) / 1000
        if s >= 86_400 { return String(localized: "\(String(s / 86_400))d \(String(s % 86_400 / 3600))h") }
        if s >= 3600 { return String(format: "%d:%02d:%02d", Int(s / 3600), Int(s % 3600 / 60), Int(s % 60)) }
        return String(format: "%d:%02d", Int(s / 60), Int(s % 60))
    }
}

/// This device's clock in milliseconds.
private func deviceNow() -> Int64 { Int64(Date().timeIntervalSince1970 * 1000) }

// MARK: - board

/// The Gomoku board as a list of moves leaves it.
struct GomokuBoardView: View {
    let moves: String
    /// A stone not placed yet: chosen, or on its way.
    var ghost: String? = nil
    /// Whether the ghost waits for a second tap.
    var ghostChosen = false
    var onPoint: ((String) -> Void)? = nil

    @Environment(\.colorScheme) private var scheme

    private static func color(_ day: UInt32, _ night: UInt32, _ dark: Bool) -> Color {
        let v = dark ? night : day
        return Color(red: Double(v >> 16 & 255) / 255, green: Double(v >> 8 & 255) / 255, blue: Double(v & 255) / 255)
    }

    /// Column and row of a point such as "hh".
    private static func place(_ point: Substring) -> (Int, Int) {
        let b = Array(point.utf8)
        return (Int(b[0]) - 97, Int(b[1]) - 97)
    }

    var body: some View {
        GeometryReader { geo in
            let side = min(geo.size.width, geo.size.height)
            Canvas { context, _ in draw(context, side: side) }
                .frame(width: side, height: side)
                .contentShape(Rectangle())
                .gesture(SpatialTapGesture().onEnded { tap in
                    let cell = side / CGFloat(Gomoku.size)
                    let column = Int(tap.location.x / cell), row = Int(tap.location.y / cell)
                    guard (0..<Gomoku.size).contains(column), (0..<Gomoku.size).contains(row) else { return }
                    onPoint?(Gomoku.point(column: column, row: row))
                }, including: onPoint == nil ? .none : .all)
        }
        .aspectRatio(1, contentMode: .fit)
        .accessibilityElement()
        .accessibilityLabel(Text("Gomoku board, \(String(Gomoku.count(moves))) moves played"))
    }

    private func draw(_ context: GraphicsContext, side: CGFloat) {
        let dark = scheme == .dark
        let n = Gomoku.size
        let cell = side / CGFloat(n)
        func at(_ column: Int, _ row: Int) -> CGPoint {
            CGPoint(x: (CGFloat(column) + 0.5) * cell, y: (CGFloat(row) + 0.5) * cell)
        }
        func circle(_ c: CGPoint, _ r: CGFloat) -> Path {
            Path(ellipseIn: CGRect(x: c.x - r, y: c.y - r, width: 2 * r, height: 2 * r))
        }
        let line = Self.color(0x7A5A2E, 0x4F3A1D, dark)
        let mark = Self.color(0xE53935, 0xD32F2F, dark)

        context.fill(Path(roundedRect: CGRect(x: 0, y: 0, width: side, height: side), cornerRadius: cell * 0.3),
                     with: .color(Self.color(0xE8C48A, 0xA98450, dark)))
        var grid = Path()
        for i in 0..<n {
            grid.move(to: at(i, 0)); grid.addLine(to: at(i, n - 1))
            grid.move(to: at(0, i)); grid.addLine(to: at(n - 1, i))
        }
        context.stroke(grid, with: .color(line), lineWidth: max(0.5, cell * 0.04))
        for (c, r) in [(3, 3), (11, 3), (7, 7), (3, 11), (11, 11)] {
            context.fill(circle(at(c, r), cell * 0.11), with: .color(line))
        }

        func stone(_ c: CGPoint, black: Bool, in context: GraphicsContext) {
            let r = cell * 0.44
            context.fill(circle(c, r), with: .color(black
                ? Self.color(0x1C1C1C, 0x111111, dark) : Self.color(0xFAFAFA, 0xEDEDED, dark)))
            context.stroke(circle(c, r), with: .color(Self.color(0x6B5330, 0x3A2A14, dark)), lineWidth: max(0.5, cell * 0.03))
        }
        var rest = moves[...]
        var index = 0
        var last: CGPoint?
        while rest.count >= 2 {
            let (c, r) = Self.place(rest.prefix(2))
            last = at(c, r)
            stone(at(c, r), black: Gomoku.isBlack(index), in: context)
            rest = rest.dropFirst(2)
            index += 1
        }
        var line5 = Gomoku.winningLine(moves)[...]
        if line5.isEmpty {
            if let last { context.fill(circle(last, cell * 0.12), with: .color(mark)) }
        } else {
            while line5.count >= 2 {
                let (c, r) = Self.place(line5.prefix(2))
                context.stroke(circle(at(c, r), cell * 0.44), with: .color(mark), lineWidth: max(1.5, cell * 0.1))
                line5 = line5.dropFirst(2)
            }
        }
        if let ghost, ghost.utf8.count == 2 {
            let (c, r) = Self.place(ghost[...])
            var faint = context
            faint.opacity = 0.55
            stone(at(c, r), black: Gomoku.isBlack(index), in: faint)
            if ghostChosen {
                context.stroke(circle(at(c, r), cell * 0.48), with: .color(mark), lineWidth: max(1.5, cell * 0.08))
            }
        }
    }
}

// MARK: - players

/// One player's side: stone, face, name and who stands behind them.
private struct GamePlayerView: View {
    let fid: String
    let side: GameContent.Side
    let supporters: [String]
    let me: String
    let names: ChatNameBook
    let toMove: Bool
    /// Nil on the card, where support is only counted, as it is for who cannot give it.
    var onSupport: (() -> Void)? = nil
    var canSupport = false

    private static let faces = 5

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 5) {
                Circle()
                    .fill(side == .black ? Color(white: 0.1) : Color(white: 0.97))
                    .overlay(Circle().strokeBorder(Color.gray, lineWidth: 1))
                    .frame(width: 12, height: 12)
                FidAvatarView(fid: fid, size: 24, isNobody: names.isNobody(fid))
                Text(GameText.name(fid, me: me, names: names))
                    .font(.callout.weight(toMove ? .bold : .regular))
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            HStack(spacing: 6) {
                let mine = supporters.contains(me)
                if let onSupport, mine || canSupport {
                    Button(action: onSupport) {
                        Label(mine ? "Supporting · \(String(supporters.count))" : "Support · \(String(supporters.count))",
                              systemImage: mine ? "heart.fill" : "heart")
                            .font(.caption)
                            .foregroundStyle(mine ? AnyShapeStyle(.red) : AnyShapeStyle(.tint))
                    }
                    .buttonStyle(.borderless)
                    .allowsHitTesting(!mine)
                } else if !supporters.isEmpty {
                    Label(String(supporters.count), systemImage: "heart.fill")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                if !supporters.isEmpty {
                    HStack(spacing: -5) {
                        // The latest to join, which is who just tapped.
                        ForEach(Array(supporters.suffix(Self.faces)), id: \.self) { fan in
                            FidAvatarView(fid: fan, size: 16, isNobody: names.isNobody(fan))
                                .help(GameText.name(fan, me: me, names: names))
                        }
                    }
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

// MARK: - card

/// A game's card in a Square's chat (GAME_SPEC §2), one per game. It follows
/// the game by itself while it is on screen.
struct GameCardView: View {
    let session: ActiveSession
    /// The `GAME` message that opened the game.
    let challenge: ImMessage
    let names: ChatNameBook
    let onOpen: (GameRef) -> Void

    @State private var error: String?

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { _ in content }
            .frame(width: 240, alignment: .leading)
    }

    @ViewBuilder
    private var content: some View {
        let board = session.gameBoard
        let me = session.liveFid
        let squareId = challenge.targetId ?? ""
        let gameId = GameContent.parse(challenge.content)?.gameId ?? ""
        let game = board.game(gameId, in: squareId)
        let now = board.dockTime(in: squareId, now: deviceNow())
        VStack(alignment: .leading, spacing: 8) {
            Label(GameText.title(game), systemImage: "checkerboard.rectangle").font(.callout.bold())
            if let game, let black = game.black, let white = game.white {
                HStack(alignment: .top, spacing: 8) {
                    GamePlayerView(fid: black, side: .black, supporters: game.blackSupporters, me: me,
                                   names: names, toMove: game.toMove == black)
                    GamePlayerView(fid: white, side: .white, supporters: game.whiteSupporters, me: me,
                                   names: names, toMove: game.toMove == white)
                }
                GomokuBoardView(moves: game.moves)
            }
            Text(line(game, gameId: gameId, now: now))
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            if let game, game.black != nil || game.status(at: now) == .open {
                let accept = game.canAccept(me, at: now) && session.canPlayGames(in: squareId)
                Button(accept ? "Accept and play" : "Open the game") {
                    if accept, board.pending(gameId) == nil {
                        do { try session.sendGame(GameContent.accept(gameId), in: squareId) } catch {
                            self.error = String(describing: error)
                            return
                        }
                    }
                    onOpen(GameRef(squareId: squareId, gameId: gameId))
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
            }
            if let error { CopyableText(error).font(.caption).foregroundStyle(.red) }
        }
        .task(id: game?.white) {
            names.resolve([game?.black, game?.white, game?.to].compactMap { $0 }, session: session)
        }
    }

    private func line(_ game: SquareGames.Game?, gameId: String, now: Int64) -> String {
        if game == nil {
            // Ours before the DOCK has returned it, or one whose record is not here.
            if challenge.status == .failed { return String(localized: "Not sent") }
            if session.gameBoard.pending(gameId) != nil { return String(localized: "Sending…") }
        }
        return GameText.status(game, me: session.liveFid, now: now, names: names)
    }
}

// MARK: - the game's window

/// One Square game with the Square's chat beside it (GAME_SPEC §2): the
/// players play, everyone else watches, supports a side and talks.
struct GameSheet: View {

    @Environment(AppState.self) private var appState

    let session: ActiveSession
    let names: ChatNameBook
    let onClose: () -> Void

    private let squareId: String
    /// Changes when a rematch is offered from here.
    @State private var gameId: String
    /// The point picked but not placed: there is no undo, so a stone takes a second tap.
    @State private var chosen: String?
    /// Once over: how many moves the slider shows; nil for all.
    @State private var replayTo: Double?
    @State private var now = deviceNow()
    @State private var confirmResign = false
    @State private var error: String?
    @State private var talk: [ImMessage] = []
    @State private var draft = ""

    init(session: ActiveSession, names: ChatNameBook, game: GameRef, onClose: @escaping () -> Void) {
        self.session = session
        self.names = names
        self.onClose = onClose
        squareId = game.squareId
        _gameId = State(initialValue: game.gameId)
    }

    private var me: String { session.liveFid }
    private var board: GameBoard { session.gameBoard }
    private var game: SquareGames.Game? { board.game(gameId, in: squareId) }
    private var dockNow: Int64 { board.dockTime(in: squareId, now: now) }
    private var conversationId: String { Conversation.id(type: .square, targetId: squareId) }

    var body: some View {
        layout
            .confirmationDialog("Resign this game? Your opponent wins.", isPresented: $confirmResign, titleVisibility: .visible) {
                Button("Resign", role: .destructive) { act(GameContent.resign(gameId)) }
                Button("Cancel", role: .cancel) {}
            }
            .task {
                loadTalk()
                while !Task.isCancelled {
                    now = deviceNow()
                    try? await Task.sleep(for: .seconds(1))
                }
            }
            .task(id: game?.white) {
                names.resolve([game?.challenger, game?.black, game?.white].compactMap { $0 }, session: session)
            }
            .onChange(of: appState.inboxRevision) { _, _ in
                now = deviceNow()
                loadTalk()
            }
    }

    #if os(macOS)
    private var layout: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .top, spacing: 16) {
                table.frame(width: 440)
                Divider()
                chat
            }
            HStack {
                if let error { CopyableText(error, font: .caption).foregroundStyle(.red) }
                Spacer()
                ForEach(actions) { action in
                    if action.main {
                        Button(action.title, action: action.run)
                            .buttonStyle(.borderedProminent).disabled(!action.enabled)
                    } else {
                        Button(action.title, action: action.run).disabled(!action.enabled)
                    }
                }
                Button("Close", action: onClose).keyboardShortcut(.cancelAction)
            }
        }
        .padding(16)
        .frame(width: 800, height: 640)
    }
    #else
    private var layout: some View {
        VStack(alignment: .leading, spacing: 8) {
            // The board gives way first when the keyboard is up.
            table.layoutPriority(1)
            if let error { CopyableText(error, font: .caption).foregroundStyle(.red) }
            Divider()
            chat.frame(minHeight: 130)
        }
        .padding(12)
        .sheetFrame(width: 560, height: 800)
        .bottomBar(back: onClose) {
            ForEach(actions) { action in
                Button(action: action.run) { Label(action.title, systemImage: action.icon) }
                    .disabled(!action.enabled)
            }
        }
    }
    #endif

    // MARK: the table

    private var table: some View {
        let game = self.game
        let sending = board.pending(gameId)
        let state = game?.status(at: dockNow)
        let over = state == .ended || state == .abandoned
        let moves = game?.moves ?? ""
        let count = Gomoku.count(moves)
        let shown = over ? min(count, Int(replayTo ?? Double(count))) : count
        return VStack(alignment: .leading, spacing: 8) {
            Text(GameText.title(game)).font(.headline)
            if let game, let black = game.black, let white = game.white {
                let can = mayPlay && sending == nil && game.canSupport(me, at: dockNow)
                HStack(alignment: .top, spacing: 12) {
                    GamePlayerView(fid: black, side: .black, supporters: game.blackSupporters, me: me, names: names,
                                   toMove: game.toMove == black,
                                   onSupport: { act(GameContent.support(gameId, side: .black)) }, canSupport: can)
                    GamePlayerView(fid: white, side: .white, supporters: game.whiteSupporters, me: me, names: names,
                                   toMove: game.toMove == white,
                                   onSupport: { act(GameContent.support(gameId, side: .white)) }, canSupport: can)
                }
            }
            if board.isUnsent(gameId) {
                Text("Your last message for this game was not sent. Please try again.")
                    .font(.callout)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Text(sending != nil && sending?.content.op != .support
                 ? String(localized: "Sending…")
                 : GameText.status(game, me: me, now: dockNow, names: names))
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            GomokuBoardView(
                moves: String(moves.prefix(2 * shown)),
                ghost: onItsWay(moves) ?? playableChoice,
                ghostChosen: onItsWay(moves) == nil,
                onPoint: pick
            )
            .frame(maxWidth: .infinity)
            if over, count > 0 {
                Slider(value: Binding(get: { Double(shown) }, set: { replayTo = $0.rounded() }), in: 0...Double(count)) {
                    Text("Replay")
                }
                .labelsHidden()
            }
        }
    }

    /// The point of a move of ours the DOCK has not returned.
    private func onItsWay(_ moves: String) -> String? {
        guard let sent = board.pending(gameId)?.content.moves, sent.count == moves.count + 2 else { return nil }
        return String(sent.suffix(2))
    }

    private var mayPlay: Bool { session.canPlayGames(in: squareId) }

    /// The picked point, while it can still be played.
    private var playableChoice: String? {
        guard let chosen, mayPlay, board.pending(gameId) == nil,
              game?.moves(with: chosen, by: me, at: dockNow) != nil else { return nil }
        return chosen
    }

    private func pick(_ point: String) {
        now = deviceNow()
        guard mayPlay, board.pending(gameId) == nil,
              game?.moves(with: point, by: me, at: dockNow) != nil else { return }
        if point == chosen { place() } else { chosen = point }
    }

    private func place() {
        guard let point = playableChoice, let list = game?.moves(with: point, by: me, at: dockNow) else { return }
        chosen = nil
        act(GameContent.move(gameId, moves: list))
    }

    @discardableResult
    private func act(_ json: String) -> Bool {
        error = nil
        defer { now = deviceNow() }
        do {
            if try session.sendGame(json, in: squareId) { return true }
            error = String(localized: "Your last message for this game is still being sent")
        } catch {
            self.error = String(describing: error)
        }
        return false
    }

    // MARK: what can be done

    private struct Action: Identifiable {
        let id: String
        let title: String
        let icon: String
        var main = false
        var enabled = true
        let run: () -> Void
    }

    private var actions: [Action] {
        guard let game, mayPlay, board.pending(gameId) == nil else { return [] }
        let state = game.status(at: dockNow)
        var out: [Action] = []
        if state == .open, game.challenger == me {
            out.append(.init(id: "cancel", title: String(localized: "Cancel the challenge"), icon: "xmark") {
                act(GameContent.cancel(gameId))
            })
        }
        if game.canAccept(me, at: dockNow) {
            out.append(.init(id: "accept", title: String(localized: "Accept and play"), icon: "checkmark", main: true) {
                act(GameContent.accept(gameId))
            })
        }
        if state == .playing, game.isPlayer(me) {
            out.append(.init(id: "resign", title: String(localized: "Resign"), icon: "flag") { confirmResign = true })
        }
        if game.canClaim(me, at: dockNow - GameText.claimMarginMs) {
            out.append(.init(id: "claim", title: String(localized: "Claim the win"), icon: "clock.badge.checkmark", main: true) {
                act(GameContent.claim(gameId, n: Gomoku.count(game.moves)))
            })
        }
        if state == .playing, game.toMove == me {
            out.append(.init(id: "place", title: String(localized: "Place the stone"), icon: "circle.inset.filled",
                             main: true, enabled: playableChoice != nil, run: place))
        }
        if state == .ended, game.isPlayer(me), game.blackInRematch != nil {
            out.append(.init(id: "rematch", title: String(localized: "Rematch"), icon: "arrow.counterclockwise", main: true) {
                rematch(of: game)
            })
        }
        return out
    }

    private func rematch(of game: SquareGames.Game) {
        guard let clock = game.clock, let other = me == game.black ? game.white : game.black else { return }
        let next = GameContent.newGameId(challenger: me)
        if act(GameContent.challenge(next, clock: clock, to: other,
                                     black: game.blackInRematch == me ? .challenger : .accepter)) {
            gameId = next
            chosen = nil
            replayTo = nil
        }
    }

    // MARK: the Square's chat

    private var chat: some View {
        VStack(alignment: .leading, spacing: 8) {
            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 6) {
                        ForEach(talk, id: \.id) { message in
                            (Text(GameText.name(message.senderId, me: me, names: names)).bold().foregroundStyle(.secondary)
                             + Text(verbatim: "  ")
                             + Text(message.isWithdrawn ? String(localized: "Message withdrawn")
                                    : message.contentType == .text ? (message.content ?? "")
                                    : (Conversation.preview(for: message) ?? "")))
                                .font(.callout)
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .id(message.id)
                        }
                    }
                }
                .defaultScrollAnchor(.bottom)
                .onChange(of: talk.last?.id) { _, last in proxy.scrollTo(last, anchor: .bottom) }
            }
            if session.canTalk(in: squareId) {
                HStack(spacing: 6) {
                    TextField("", text: $draft, prompt: Text("Say something to the Square"))
                        .textFieldStyle(.roundedBorder)
                        .onSubmit(say)
                    Button(action: say) {
                        Label("Send", systemImage: "paperplane.fill").labelStyle(.iconOnly)
                    }
                    .disabled(draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func loadTalk() {
        talk = ((try? session.chat.page(conversationId).messages) ?? []).filter { $0.contentType != .game }
        names.resolve(talk.compactMap(\.senderId), session: session)
    }

    private func say() {
        let text = draft.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { return }
        let fid = me
        do {
            guard let square = try session.conversations.get(id: conversationId) else { return }
            _ = try session.chat.send(
                ImMessage.text(type: .square, from: fid, to: squareId, text).named(), in: square, as: fid
            )
            draft = ""
            loadTalk()
            Task { _ = try? await session.courier.drainOutbox(as: fid) }
        } catch {
            self.error = String(describing: error)
        }
    }
}
