import SwiftUI
import FCDomain
import FCUI

// A Square's or Room's games (GAME_SPEC): the card in the chat and the game's own
// window. The board is in GameBoardView.swift. The Mac and iOS apps hold the same file; what differs is
// under `#if os(macOS)`.

/// Which game to open, and where.
struct GameRef: Identifiable, Equatable {
    let chat: GameChat
    let gameId: String
    var id: String { gameId }
}

// MARK: - words

/// The words of a game, the same on its card and in its window.
enum GameText {

    /// Claims are offered this long after the time ran out, so none is sent too early (GAME_SPEC §5).
    static let claimMarginMs: Int64 = 10_000

    /// `kind`: of a game not here yet, when it is known.
    static func title(_ game: SquareGames.Game?, kind: GameKind? = nil) -> String {
        // A game this version does not know has no kind either.
        guard let game, let known = game.kind else {
            return game == nil ? kind.map(name(of:)) ?? String(localized: "Game") : String(localized: "Game")
        }
        return game.clock == .live ? String(localized: "\(name(of: known)) · Live") : String(localized: "\(name(of: known)) · Slow")
    }

    static func name(of kind: GameKind) -> String {
        switch kind {
        case .gomoku: return String(localized: "Gomoku")
        case .chess: return String(localized: "Chess")
        case .xiangqi: return String(localized: "Xiangqi")
        case .go9: return String(localized: "Go 9×9")
        case .go19: return String(localized: "Go 19×19")
        }
    }

    static func about(_ kind: GameKind) -> String {
        switch kind {
        case .gomoku: return String(localized: "Five in a row wins. Whoever accepts plays black and moves first.")
        case .chess: return String(localized: "Whoever accepts plays white and moves first.")
        case .xiangqi: return String(localized: "Chinese chess. Whoever accepts plays red and moves first.")
        case .go9:
            return String(localized: "The larger territory wins. Whoever accepts plays black and moves first; White gets 7.5 points.")
        case .go19:
            return String(localized: "The full board, for a long game. Whoever accepts plays black and moves first; White gets 7.5 points.")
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
            return resultReason(game, me: me, names: names)
        case .playing:
            var line = turn(game, me: me, left: left, names: names)
            if game.kind?.pieces?.position(game.moves)?.check == true { line = String(localized: "Check! \(line)") }
            if let go = game.kind?.go {
                return [line, goNote(game, go, me: me, names: names)].compactMap { $0 }.joined(separator: "\n")
            }
            guard let by = game.drawOfferedBy else {
                return game.isDrawDeclined(me) ? line + "\n" + String(localized: "Your offer of a draw was declined") : line
            }
            let offer = by == me ? String(localized: "You offered a draw")
                : game.isPlayer(me) ? String(localized: "\(name(by)) offers a draw. Agree or decline.")
                : String(localized: "\(name(by)) offers a draw")
            return line + "\n" + offer
        }
    }

    /// Go: what the players must know beside whose turn it is, or nil.
    @MainActor
    private static func goNote(_ game: SquareGames.Game, _ go: Go, me: String, names: ChatNameBook) -> String? {
        guard let position = go.position(game.moves) else { return nil }
        if game.isMarked { return count(position.score(dead: game.dead ?? "")) }
        if game.isDisputed {
            return String(localized: "The players did not agree on the dead stones, so play goes on. Capture them: when both pass again, every stone on the board counts as alive.")
        }
        if position.isLastStage {
            return String(localized: "When both pass again, the game ends and every stone on the board counts as alive.")
        }
        if position.isPause || !game.moves.hasSuffix(Go.pass) { return nil }
        return String(localized: "\(name(game.toMove == game.first ? game.second : game.first, me: me, names: names)) passed")
    }

    /// Go: the points of each side.
    static func count(_ score: Go.Score) -> String {
        let leads = score.leadHalves > 0 ? String(localized: "Black leads by \(points(score))")
            : String(localized: "White leads by \(points(score))")
        return String(localized: "Black \(String(score.first)), White \(String(score.second)) + 7.5 (\(leads))")
    }

    /// By how much the leader leads, always a half.
    private static func points(_ score: Go.Score) -> String { "\(abs(score.leadHalves) / 2).5" }

    /// Go: the stones to show as dead in the count, or nil when nothing is counted.
    static func counted(_ game: SquareGames.Game?) -> String? {
        guard let game else { return nil }
        if game.end == .score { return game.dead ?? "" }
        return game.isMarked ? game.dead : nil
    }

    /// Whose move it is, and the time left.
    @MainActor
    private static func turn(_ game: SquareGames.Game, me: String, left: Int64, names: ChatNameBook) -> String {
        if game.isCatchingUp { return String(localized: "Catching up on missing moves…") }
        let mine = game.toMove == me, who = name(game.toMove, me: me, names: names)
        if left < 0 {
            return mine
                ? String(localized: "You are out of time. Move before your opponent claims the win.")
                : String(localized: "\(who) is out of time")
        }
        if game.isMarked {
            return mine ? String(localized: "The faded stones are marked dead. Do you agree? · \(Self.left(left))")
                : String(localized: "\(who) is checking the dead stones · \(Self.left(left))")
        }
        if let toMove = game.toMove, game.canMark(toMove, at: game.lastTime) {
            return mine ? String(localized: "You both passed. Tap the dead stones, then Done marking · \(Self.left(left))")
                : String(localized: "\(who) is marking the dead stones · \(Self.left(left))")
        }
        return mine
            ? String(localized: "Your move · \(Self.left(left))")
            : String(localized: "\(who) to move · \(Self.left(left))")
    }

    @MainActor
    static func resultTitle(_ game: SquareGames.Game, me: String, names: ChatNameBook) -> String {
        switch game.outcome(for: me) {
        case .won: return String(localized: "You won!")
        case .lost: return game.end == .resign ? String(localized: "You resigned") : String(localized: "You lost")
        case .drawn: return String(localized: "A draw")
        case .watched: return String(localized: "\(name(game.winner, me: me, names: names)) won")
        case nil: return ""
        }
    }

    /// Why it ended. Whoever resigned knows, and is only told who won.
    @MainActor
    static func resultReason(_ game: SquareGames.Game, me: String, names: ChatNameBook) -> String {
        let who = name(game.winner, me: me, names: names)
        switch game.end {
        case .five: return String(localized: "\(who) won with five in a row")
        case .full: return String(localized: "A draw: the board is full")
        case .checkmate: return String(localized: "\(who) won by checkmate")
        case .stalemate:
            return game.winner == nil ? String(localized: "A draw: stalemate")
                : String(localized: "\(who) won: the other player cannot move")
        case .perpetualCheck: return String(localized: "\(who) won: the other player only gave check")
        case .material: return String(localized: "A draw: neither side has the pieces to win")
        case .repetition: return String(localized: "A draw: the same position three times")
        case .noProgress: return String(localized: "A draw: too many moves without progress")
        case .tooLong: return String(localized: "A draw: the game is too long")
        case .agreed: return String(localized: "A draw by agreement")
        case .score:
            guard let score = game.kind?.go?.position(game.moves)?.score(dead: counted(game) ?? "") else { return "" }
            return String(localized: "\(who) won by \(points(score)) points")
        case .resign:
            return game.outcome(for: me) == .lost ? String(localized: "\(who) won")
                : String(localized: "\(who) won: the other player resigned")
        case .timeout: return String(localized: "\(who) won on time")
        case nil: return ""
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

/// What is going on; the result of an ended game stands out above it.
private struct GameStatusView: View {
    let game: SquareGames.Game?
    let line: String
    let me: String
    let names: ChatNameBook

    @Environment(\.colorScheme) private var scheme

    var body: some View {
        if let game, let outcome = game.outcome(for: me) {
            (Text(verbatim: GameText.resultTitle(game, me: me, names: names) + "\n") + Text(verbatim: line))
                .bold()
                .foregroundStyle(GameColor.of(outcome, scheme))
                .fixedSize(horizontal: false, vertical: true)
        } else {
            Text(verbatim: line).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
    }
}

// MARK: - players

/// One player's side: stone, face, name and who stands behind them.
private struct GamePlayerView: View {
    let fid: String
    let kind: GameKind
    let side: GameContent.Side
    let supporters: [String]
    let me: String
    let names: ChatNameBook
    let toMove: Bool
    /// Nil on the card, where support is only counted, as it is for who cannot give it.
    var onSupport: (() -> Void)? = nil
    var canSupport = false

    private static let faces = 5

    @Environment(\.colorScheme) private var scheme

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 5) {
                Circle()
                    .fill(GameColor.of(side, in: kind, scheme))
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

/// A game's card in its chat (GAME_SPEC §2), one per game. It follows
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
        let chat = GameChat(challenge.type ?? .square, challenge.targetId ?? "")
        let opening = GameContent.parse(challenge.content)
        let gameId = opening?.gameId ?? ""
        let game = board.game(gameId, in: chat)
        let now = board.dockTime(in: chat, now: deviceNow())
        VStack(alignment: .leading, spacing: 8) {
            Label(GameText.title(game, kind: opening?.kind), systemImage: "checkerboard.rectangle").font(.callout.bold())
            if let game, let kind = game.kind, let first = game.first, let second = game.second {
                HStack(alignment: .top, spacing: 8) {
                    GamePlayerView(fid: first, kind: kind, side: .first, supporters: game.firstSupporters, me: me,
                                   names: names, toMove: game.toMove == first)
                    GamePlayerView(fid: second, kind: kind, side: .second, supporters: game.secondSupporters, me: me,
                                   names: names, toMove: game.toMove == second)
                }
                GameBoardView(kind: kind, moves: game.moves, flipped: me == second, dead: GameText.counted(game))
            }
            GameStatusView(game: game, line: line(game, gameId: gameId, now: now), me: me, names: names).font(.caption)
            if let game, let kind = game.kind, game.first != nil || game.status(at: now) == .open {
                let accept = game.canAccept(me, at: now) && session.canPlayGames(in: chat)
                Button(accept ? "Accept and play" : "Open the game") {
                    if accept, board.pending(gameId) == nil {
                        do { try session.sendGame(GameContent.accept(kind, gameId), in: chat) } catch {
                            self.error = String(describing: error)
                            return
                        }
                    }
                    onOpen(GameRef(chat: chat, gameId: gameId))
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
            }
            if let error { CopyableText(error).font(.caption).foregroundStyle(.red) }
        }
        .task(id: game?.second) {
            names.resolve([game?.first, game?.second, game?.to].compactMap { $0 }, session: session)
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

// MARK: - a chat's games

/// A chat's games: start one, or go to one being played there (GAME_SPEC §2).
struct GamesSheet: View {
    let session: ActiveSession
    let names: ChatNameBook
    let chat: GameChat
    let chatName: String
    let onStart: (GameKind, GameContent.Clock) -> Void
    let onOpen: (GameRef) -> Void
    let onClose: () -> Void

    var body: some View {
        #if os(macOS)
        VStack(alignment: .leading, spacing: 12) {
            list
            HStack {
                Spacer()
                Button("Close", action: onClose).keyboardShortcut(.cancelAction)
            }
        }
        .padding(16)
        .frame(width: 420, height: 480)
        #else
        list
            .padding(12)
            .sheetFrame(width: 420, height: 480)
            .bottomBar(back: onClose)
        #endif
    }

    private var list: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 10) {
                Text("Games").font(.headline)
                if session.canPlayGames(in: chat) { start }
                Text("Now in \(chatName)").font(.caption).foregroundStyle(.secondary)
                TimelineView(.periodic(from: .now, by: 1)) { _ in running }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private var start: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Start a game. The time is for each move.").font(.caption).foregroundStyle(.secondary)
            ForEach(GameKind.allCases, id: \.self) { kind in
                VStack(alignment: .leading, spacing: 8) {
                    Label(GameText.name(of: kind), systemImage: "checkerboard.rectangle").font(.callout.bold())
                    Text(GameText.about(kind))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    HStack(spacing: 8) {
                        Button { onStart(kind, .live) } label: { Text("Live · 2 min").frame(maxWidth: .infinity) }
                        Button { onStart(kind, .slow) } label: { Text("Slow · 24 h").frame(maxWidth: .infinity) }
                    }
                    .buttonStyle(.borderedProminent)
                }
                .modifier(GameBox())
            }
        }
        .padding(.bottom, 10)
    }

    @ViewBuilder
    private var running: some View {
        let board = session.gameBoard
        let device = deviceNow()
        let now = board.dockTime(in: chat, now: device)
        let games = board.running(in: chat, now: device)
        VStack(alignment: .leading, spacing: 8) {
            if games.isEmpty { Text("No game is being played here now.").font(.callout) }
            ForEach(games) { game in
                Button { onOpen(GameRef(chat: chat, gameId: game.id)) } label: { row(game, now: now) }
                    .buttonStyle(.plain)
            }
        }
        .task(id: games.map { $0.id + ($0.second ?? "") }) {
            names.resolve(games.flatMap { [$0.challenger, $0.first, $0.second, $0.to].compactMap { $0 } }, session: session)
        }
    }

    private func row(_ game: SquareGames.Game, now: Int64) -> some View {
        HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 3) {
                Text(GameText.title(game)).font(.callout.bold())
                if game.first != nil {
                    let first = GameText.name(game.first, me: session.liveFid, names: names)
                    let second = GameText.name(game.second, me: session.liveFid, names: names)
                    Text("\(first) vs \(second)").font(.callout)
                }
                Text(GameText.status(game, me: session.liveFid, now: now, names: names))
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .multilineTextAlignment(.leading)
            Spacer()
            Image(systemName: "chevron.right").font(.caption).foregroundStyle(.tertiary)
        }
        .modifier(GameBox())
        .contentShape(Rectangle())
    }
}

private struct GameBox: ViewModifier {
    func body(content: Content) -> some View {
        content
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(RoundedRectangle(cornerRadius: 8).strokeBorder(Color.gray.opacity(0.4)))
    }
}

/// The chat pane's two game sheets: a chat's games, and one game.
struct GameSheets: ViewModifier {
    let session: ActiveSession
    let names: ChatNameBook
    /// The chat whose games page is open.
    @Binding var gamesIn: Conversation?
    /// The game whose window is open.
    @Binding var openGame: GameRef?
    let onStart: (GameKind, GameContent.Clock, Conversation) -> Void
    /// A game's window was closed.
    let onClosed: () -> Void

    /// Picked on the games page; opens once that sheet is gone.
    @State private var next: GameRef?

    func body(content: Content) -> some View {
        content
            .sheet(item: $openGame, onDismiss: onClosed) { game in
                GameSheet(session: session, names: names, game: game, onClose: { openGame = nil })
            }
            .sheet(item: $gamesIn, onDismiss: openNext) { conversation in
                GamesSheet(
                    session: session, names: names,
                    chat: GameChat(conversation.type, conversation.targetId), chatName: ChatFormat.title(of: conversation),
                    onStart: { kind, clock in
                        gamesIn = nil
                        onStart(kind, clock, conversation)
                    },
                    onOpen: { game in
                        next = game
                        gamesIn = nil
                    },
                    onClose: { gamesIn = nil }
                )
            }
    }

    private func openNext() {
        guard let game = next else { return }
        next = nil
        openGame = game
    }
}

// MARK: - the game's window

/// One game with its chat beside it (GAME_SPEC §2): the
/// players play, everyone else watches, supports a side and talks.
struct GameSheet: View {

    @Environment(AppState.self) private var appState

    let session: ActiveSession
    let names: ChatNameBook
    let onClose: () -> Void

    private let chat: GameChat
    /// Changes when a rematch is offered from here.
    @State private var gameId: String
    /// What is picked on the board but not played: there is no undo, so a move takes a second tap.
    @State private var picker = MovePicker()
    /// What to tap next, after the move button was pressed too early.
    @State private var tip: String?
    @State private var askPromotion = false
    @State private var confirmDraw = false
    /// Go: the stones marked dead so far, and the moves they were marked after.
    @State private var marked = (dead: "", after: "")
    /// Go: the moves after which the user would rather play on than mark.
    @State private var playOnAfter: String?
    @State private var confirmPass = false
    @State private var confirmCount = false
    /// Whether the game was still going on while this window was open.
    @State private var sawPlaying = false
    /// The ended game whose result covers the window.
    @State private var result: SquareGames.Game?
    /// Once over: how many moves the slider shows; nil for all.
    @State private var replayTo: Double?
    @State private var now = deviceNow()
    @State private var confirmResign = false
    @State private var error: String?
    @State private var talk: [ImMessage] = []
    @State private var draft = ""

    /// The ends shown since the app started, by user and game.
    private static var resultsShown: Set<String> = []
    /// To a player who was away, a result is shown this long after the end.
    private static let resultFreshMs: Int64 = 24 * 3_600_000

    init(session: ActiveSession, names: ChatNameBook, game: GameRef, onClose: @escaping () -> Void) {
        self.session = session
        self.names = names
        self.onClose = onClose
        chat = game.chat
        _gameId = State(initialValue: game.gameId)
    }

    private var me: String { session.liveFid }
    private var board: GameBoard { session.gameBoard }
    private var game: SquareGames.Game? { board.game(gameId, in: chat) }
    /// Known from the challenge while that is still on its way.
    private var kind: GameKind? { game?.kind ?? board.pending(gameId)?.content.kind }
    private var dockNow: Int64 { board.dockTime(in: chat, now: now) }
    private var conversationId: String { chat.conversationId }

    var body: some View {
        layout
            .confirmationDialog("Resign this game? Your opponent wins.", isPresented: $confirmResign, titleVisibility: .visible) {
                Button("Resign", role: .destructive) { act { GameContent.resign($0, gameId) } }
                Button("Cancel", role: .cancel) {}
            }
            .confirmationDialog(
                agrees ? "Agree to a draw? The game ends with no winner."
                    : "Offer a draw? The offer stands until your opponent moves or declines.",
                isPresented: $confirmDraw, titleVisibility: .visible
            ) {
                Button(agrees ? "Agree to a draw" : "Offer a draw") {
                    let n = game?.moveCount ?? 0
                    act { GameContent.draw($0, gameId, n: n) }
                }
                Button("Cancel", role: .cancel) {}
            }
            .confirmationDialog(passWords, isPresented: $confirmPass, titleVisibility: .visible) {
                Button("Pass the turn") { make(Go.pass) }
                Button("Cancel", role: .cancel) {}
            }
            .confirmationDialog(countWords, isPresented: $confirmCount, titleVisibility: .visible) {
                Button("Agree") { judge(true) }
                Button("Cancel", role: .cancel) {}
            }
            .confirmationDialog("Promote the pawn to", isPresented: $askPromotion, titleVisibility: .visible) {
                Button("Queen") { picker.promote(to: "Q") }
                Button("Rook") { picker.promote(to: "R") }
                Button("Bishop") { picker.promote(to: "B") }
                Button("Knight") { picker.promote(to: "N") }
                Button("Cancel", role: .cancel) {}
            }
            .overlay {
                if let result, let outcome = result.outcome(for: me) {
                    GameResultView(
                        outcome: outcome, title: GameText.resultTitle(result, me: me, names: names),
                        reason: GameText.resultReason(result, me: me, names: names), onClose: { self.result = nil }
                    )
                    .ignoresSafeArea()
                }
            }
            .onChange(of: now, initial: true) { _, _ in tick() }
            .task {
                loadTalk()
                while !Task.isCancelled {
                    now = deviceNow()
                    try? await Task.sleep(for: .seconds(1))
                }
            }
            .task(id: game?.second) {
                names.resolve([game?.challenger, game?.first, game?.second].compactMap { $0 }, session: session)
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
                talkPane
            }
            HStack {
                // Resign at the left end, the move at the right; Close where a
                // second click meant for the move cannot hit it.
                ForEach(actions.filter { $0.id == "resign" }) { Button($0.title, action: $0.run) }
                Button("Close", action: onClose).keyboardShortcut(.cancelAction)
                if let error { CopyableText(error, font: .caption).foregroundStyle(.red) }
                Spacer()
                ForEach(actions.filter { $0.id != "resign" }) { action in
                    if action.main {
                        Button(action.title, action: action.run)
                            .buttonStyle(.borderedProminent).disabled(!action.enabled).opacity(action.prompt ? 0.5 : 1)
                    } else {
                        Button(action.title, action: action.run).disabled(!action.enabled)
                    }
                }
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
            talkPane.frame(minHeight: 130)
        }
        .padding(12)
        .sheetFrame(width: 560, height: 800)
        .bottomBar(back: onClose) {
            ForEach(actions) { action in
                Button(action: action.run) { Label(action.title, systemImage: action.icon) }
                    .disabled(!action.enabled)
                    // Only a prompt: faded, though it can be pressed.
                    .opacity(action.prompt ? 0.5 : 1)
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
        let kind = self.kind ?? .gomoku
        let count = kind.rules.count(moves)
        let shown = over ? min(count, Int(replayTo ?? Double(count))) : count
        return VStack(alignment: .leading, spacing: 8) {
            Text(GameText.title(game, kind: self.kind)).font(.headline)
            if let game, let kind = game.kind, let first = game.first, let second = game.second {
                let can = mayPlay && sending == nil && game.canSupport(me, at: dockNow)
                HStack(alignment: .top, spacing: 12) {
                    GamePlayerView(fid: first, kind: kind, side: .first, supporters: game.firstSupporters, me: me, names: names,
                                   toMove: game.toMove == first,
                                   onSupport: { act { GameContent.support($0, gameId, side: .first) } }, canSupport: can)
                    GamePlayerView(fid: second, kind: kind, side: .second, supporters: game.secondSupporters, me: me, names: names,
                                   toMove: game.toMove == second,
                                   onSupport: { act { GameContent.support($0, gameId, side: .second) } }, canSupport: can)
                }
            }
            GameBoardView(
                kind: kind,
                moves: kind.rules.first(shown, of: moves),
                flipped: me == game?.second,
                dead: over && shown < count ? nil : isMarking ? game.map(dead(in:)) : GameText.counted(game),
                ghost: onItsWay(moves) ?? picker.chosen,
                ghostChosen: onItsWay(moves) == nil,
                selected: picker.picked,
                targets: picker.targets(in: game),
                onPoint: pick
            )
            .frame(maxWidth: .infinity)
            if over, count > 0 {
                Slider(value: Binding(get: { Double(shown) }, set: { replayTo = $0.rounded() }), in: 0...Double(count)) {
                    Text("Replay")
                }
                .labelsHidden()
            }
            words(game, sending).frame(maxWidth: .infinity, minHeight: 34, alignment: .top)
        }
    }

    /// What is going on and what to do, between the board and the buttons.
    private func words(_ game: SquareGames.Game?, _ sending: GameBoard.Pending?) -> some View {
        VStack(spacing: 4) {
            if board.isUnsent(gameId) {
                Text("Your last message for this game was not sent. Please try again.").foregroundStyle(.red)
            }
            GameStatusView(game: game, line: sending != nil && sending?.content.op != .support
                           ? String(localized: "Sending…")
                           : GameText.status(game, me: me, now: dockNow, names: names), me: me, names: names)
            if isMarking, let game, let score = game.kind?.go?.position(game.moves)?.score(dead: dead(in: game)) {
                Text(verbatim: GameText.count(score)).foregroundStyle(.secondary)
            }
            if let tip { Text(verbatim: tip).bold().foregroundStyle(.tint) }
        }
        .font(.callout)
        .multilineTextAlignment(.center)
        .fixedSize(horizontal: false, vertical: true)
    }

    /// A move of ours the DOCK has not returned.
    private func onItsWay(_ moves: String) -> String? {
        guard let content = board.pending(gameId)?.content, let sent = content.moves, let rules = content.kind?.rules,
              sent.hasPrefix(moves), rules.count(sent) == rules.count(moves) + 1 else { return nil }
        return String(sent.dropFirst(moves.count))
    }

    private var mayPlay: Bool { session.canPlayGames(in: chat) }

    private var myTurn: Bool {
        guard let game, mayPlay, board.pending(gameId) == nil else { return false }
        return game.status(at: dockNow) == .playing && game.toMove == me
    }

    /// Go: whether taps on the board mark dead stones now.
    private var isMarking: Bool {
        guard let game, myTurn else { return false }
        return game.canMark(me, at: dockNow) && game.moves != playOnAfter
    }

    private func dead(in game: SquareGames.Game) -> String { marked.after == game.moves ? marked.dead : "" }

    /// What passing now would mean.
    private var passWords: String {
        guard let game, let go = game.kind?.go, let list = game.moves(with: Go.pass, by: me, at: dockNow) else { return "" }
        if go.result(list) != nil { return String(localized: "Pass and end the game? Every stone left on the board counts as alive.") }
        if go.position(list)?.isPause == true {
            return String(localized: "Pass? You will both have passed, so your opponent can mark the dead stones and you check them.")
        }
        return String(localized: "Pass, without placing a stone?")
    }

    private var countWords: String {
        guard let game, let dead = game.dead, let score = game.kind?.go?.position(game.moves)?.score(dead: dead) else { return "" }
        return String(localized: "End the game with this count?") + "\n" + GameText.count(score)
    }

    private func judge(_ agree: Bool) {
        let n = game?.moveCount ?? 0
        act { GameContent.judge($0, gameId, n: n, agree: agree) }
    }

    private var agrees: Bool { game?.drawOfferedBy != nil }

    /// Each second, and whenever the game changed.
    private func tick() {
        session.fillGame(gameId, in: chat)
        let turn = myTurn
        var kept = picker
        kept.keepValid(in: game, by: me, myTurn: turn && !isMarking && game?.isMarked != true, at: dockNow)
        if kept != picker { picker = kept }
        if !turn { tip = nil }

        guard let game else { return }
        if game.status(at: dockNow) == .playing, !sawPlaying { sawPlaying = true }
        // The end, once: as it happens, or to a player who was away when it did.
        guard game.status == .ended, sawPlaying || game.isPlayer(me) && dockNow - game.lastTime < Self.resultFreshMs,
              Self.resultsShown.insert(me + "|" + gameId).inserted else { return }
        result = game
    }

    private func pick(_ point: String) {
        now = deviceNow()
        tip = nil
        guard myTurn, let game, !game.isMarked else { return }
        if let go = game.kind?.go {
            if isMarking {
                marked = (go.toggle(point, in: dead(in: game), after: game.moves), game.moves)
                return
            }
            if go.position(game.moves)?.stone(at: point) == nil, game.moves(with: point, by: me, at: dockNow) == nil {
                tip = String(localized: "You cannot play there: the stone would have no liberty, or an earlier position would come back")
            }
        }
        switch picker.tap(point, in: game, by: me, at: dockNow) {
        case .marked: break
        case .make: play()
        case .promote: askPromotion = true
        }
    }

    /// The move button: make the chosen move, or say what to tap first.
    private func play() {
        now = deviceNow()
        guard let chosen = picker.chosen else {
            picker.hint()
            tip = game?.kind?.pieces == nil ? String(localized: "Tap a point on the board")
                : picker.picked == nil ? String(localized: "Tap one of the ringed pieces")
                : String(localized: "Tap one of the marked squares")
            return
        }
        make(chosen)
    }

    private func make(_ move: String) {
        now = deviceNow()
        guard myTurn, let list = game?.moves(with: move, by: me, at: dockNow) else { return }
        if act({ GameContent.move($0, gameId, moves: list) }) { picker.clear() }
    }

    /// Send what `json` makes for this game's kind.
    @discardableResult
    private func act(_ json: (GameKind) -> String) -> Bool {
        error = nil
        defer { now = deviceNow() }
        guard let kind else { return false }
        do {
            if try session.sendGame(json(kind), in: chat) { return true }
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
        /// Pressed, it only says what to do first.
        var prompt = false
        let run: () -> Void
    }

    /// Resign first, what is pressed most last.
    private var actions: [Action] {
        guard let game, mayPlay, board.pending(gameId) == nil else { return [] }
        let state = game.status(at: dockNow)
        var out: [Action] = []
        if state == .playing, game.isPlayer(me) {
            out.append(.init(id: "resign", title: String(localized: "Resign"), icon: "flag") { confirmResign = true })
        }
        if state == .open, game.challenger == me {
            out.append(.init(id: "cancel", title: String(localized: "Cancel the challenge"), icon: "xmark") {
                act { GameContent.cancel($0, gameId) }
            })
        }
        if game.canDraw(me, at: dockNow) {
            out.append(.init(id: "draw", title: agrees ? String(localized: "Agree to a draw") : String(localized: "Offer a draw"),
                             icon: "equal") { confirmDraw = true })
        }
        if game.canDecline(me, at: dockNow) {
            out.append(.init(id: "decline", title: String(localized: "Decline the draw"), icon: "xmark") {
                act { GameContent.decline($0, gameId, n: game.moveCount) }
            })
        }
        if game.canClaim(me, at: dockNow - GameText.claimMarginMs) {
            out.append(.init(id: "claim", title: String(localized: "Claim the win"), icon: "clock.badge.checkmark", main: true) {
                act { GameContent.claim($0, gameId, n: game.moveCount) }
            })
        }
        if state == .ended, game.isPlayer(me) {
            out.append(.init(id: "rematch", title: String(localized: "Rematch"), icon: "arrow.counterclockwise", main: true) {
                rematch(of: game)
            })
        }
        if game.canAccept(me, at: dockNow) {
            out.append(.init(id: "accept", title: String(localized: "Accept and play"), icon: "checkmark", main: true) {
                act { GameContent.accept($0, gameId) }
            })
        }
        if myTurn { out += turnActions(game) }
        return out
    }

    /// What the one whose turn it is can do; in Go also mark and count.
    private func turnActions(_ game: SquareGames.Game) -> [Action] {
        guard game.kind?.go != nil else { return [moveAction(game)] }
        if game.canJudge(me, at: dockNow) {
            return [
                .init(id: "dispute", title: String(localized: "Disagree"), icon: "xmark") { judge(false) },
                .init(id: "place", title: String(localized: "Agree"), icon: "checkmark", main: true) { confirmCount = true }
            ]
        }
        var out: [Action] = []
        if game.canMark(me, at: dockNow) {
            let marking = isMarking
            out.append(.init(id: "goOn", title: marking ? String(localized: "Play on") : String(localized: "Mark dead"),
                             icon: marking ? "play" : "hand.tap") {
                playOnAfter = marking ? game.moves : nil
                picker.clear()
            })
            if marking {
                let dead = dead(in: game)
                return out + [.init(id: "place", title: String(localized: "Done marking"), icon: "checkmark", main: true) {
                    act { GameContent.mark($0, gameId, n: game.moveCount, dead: dead) }
                }]
            }
        }
        out.append(.init(id: "pass", title: String(localized: "Pass the turn"), icon: "forward.end") { confirmPass = true })
        return out + [moveAction(game)]
    }

    private func moveAction(_ game: SquareGames.Game) -> Action {
        let ready = picker.chosen != nil
        let title = ready ? String(localized: "Confirm move")
            : game.kind?.pieces == nil || picker.picked != nil ? String(localized: "Choose where") : String(localized: "Pick a piece")
        return .init(id: "place", title: title, icon: ready ? "checkmark" : "hand.tap", main: true, prompt: !ready, run: play)
    }

    private func rematch(of game: SquareGames.Game) {
        guard let clock = game.clock, let other = me == game.first ? game.second : game.first else { return }
        let next = GameContent.newGameId(challenger: me)
        if act({ GameContent.challenge($0, next, clock: clock, to: other,
                                       first: game.firstInRematch == me ? .challenger : .accepter) }) {
            gameId = next
            picker.clear()
            replayTo = nil
            sawPlaying = false
        }
    }

    // MARK: the chat

    private var talkPane: some View {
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
            if session.canTalk(in: chat) {
                HStack(spacing: 6) {
                    TextField("", text: $draft, prompt: Text("Say something here"))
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
            guard let conversation = try session.conversations.get(id: conversationId) else { return }
            _ = try session.chat.send(
                ImMessage.text(type: chat.type, from: fid, to: chat.id, text).named(), in: conversation, as: fid
            )
            draft = ""
            loadTalk()
            Task { _ = try? await session.courier.drainOutbox(as: fid) }
        } catch {
            self.error = String(describing: error)
        }
    }
}
