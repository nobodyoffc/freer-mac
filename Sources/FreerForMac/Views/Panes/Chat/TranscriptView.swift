import SwiftUI
import AppKit
import FCCore
import FCDomain
import FCUI

/// The transcript's scroll view, which rows measure themselves against
/// to tell whether they are on screen.
private let transcriptViewport = "transcript.viewport"

/// Whether a row overlaps the transcript's viewport. Both rectangles are
/// in the row's own coordinates: `bounds(of:)` converts the viewport.
private func isOnTranscriptScreen(_ geometry: GeometryProxy) -> Bool {
    guard let viewport = geometry.bounds(of: .named(transcriptViewport)) else { return false }
    return CGRect(origin: .zero, size: geometry.size).intersects(viewport)
}

/// The messages of one conversation.
///
/// The transcript itself is the one part of the pane that genuinely is
/// the same for all four flavours: a bubble, who said it, when, and what
/// happened to it. Everything that differs — who may be here, what
/// sealing applies, what the menu offers — was decided before this view
/// is reached, which is why it takes a ``ChatModeStyle`` only to tint
/// its own chrome and never to branch on.
struct TranscriptView: View {

    @Environment(\.inspectFid) private var inspectFid

    let session: ActiveSession
    let style: ChatModeStyle
    let conversation: Conversation
    let page: MessagesStore.Page
    let player: VoicePlayer
    /// Who the FIDs in this transcript are. Read-only here — the pane
    /// owns it and fills it as threads are opened.
    let names: ChatNameBook

    let onLoadOlder: () -> Void
    /// Files being fetched or that failed to, by data id. The pane runs
    /// the transfers; the card only draws where each one stands.
    let downloads: [String: ChatFileDownload]
    let onDownload: (ImMessage) -> Void
    /// Ask the members for one symkey version. The pane owns the sheet,
    /// so the row only names what it needs.
    let onAskForKey: (Int64) -> Void
    /// Put one of our sent messages in the composer for editing.
    var onEdit: (ImMessage) -> Void = { _ in }
    /// Ask to withdraw one of our sent messages. The pane confirms.
    var onWithdraw: (ImMessage) -> Void = { _ in }
    /// Quote a message in the reply being written.
    var onReply: (ImMessage) -> Void = { _ in }
    /// One of ours that failed to send: queue it again, take its words back
    /// into the composer, or drop it. Nobody received it, so none of these
    /// is seen by anyone else.
    var onResend: (ImMessage) -> Void = { _ in }
    var onEditUnsent: (ImMessage) -> Void = { _ in }
    var onDiscardUnsent: (ImMessage) -> Void = { _ in }
    /// Delete a message from this Mac only. The pane confirms.
    var onDeleteForMe: (ImMessage) -> Void = { _ in }
    /// Forward these messages to other chats. The pane opens the sheet.
    var onForward: ([ImMessage]) -> Void = { _ in }
    /// Start picking messages to forward, with this one picked.
    var onSelect: (ImMessage) -> Void = { _ in }
    /// The ids picked to forward; non-nil while picking, when a click on a
    /// row picks it instead of acting on what is in it.
    var picked: Set<String>? = nil
    var onTogglePick: (ImMessage) -> Void = { _ in }
    /// Write `@` and this FID's name into the draft. Nil in a P2P
    /// thread, where there is nobody else to point at.
    var onMention: ((String) -> Void)? = nil
    /// The live identity's CID, so a mention of it by name is found.
    var myCid: String? = nil
    /// Who may announce here — a team's owner and managers, a room's
    /// owner. Their announcements are drawn as one; anybody else's
    /// `[ANNOUNCEMENT]` is the text it is.
    var announcers: Set<String> = []
    /// Where the new part of this thread began when it was opened. The
    /// pane reads it before it marks the thread read.
    var newMark: NewMessagesMark? = nil
    /// Open a Square game. The pane owns the sheet.
    var onOpenGame: (GameRef) -> Void = { _ in }

    /// The empty row pinned under the last bubble. Scrolling to a bubble
    /// would stop at the top of a tall one; scrolling here always lands
    /// on the true end of the transcript.
    private static let bottomAnchor = "transcript.bottom"

    /// The conversation whose end we have already landed on. A jump
    /// within a transcript that is already on screen animates; the first
    /// landing in one that is merely being opened does not, so a thread
    /// *starts* at its newest message instead of animating down to it in
    /// front of the user.
    ///
    /// Keyed by conversation rather than a flag, so it cannot be left
    /// true from the previous thread by whichever `onChange` SwiftUI
    /// happens to run first on a switch.
    @State private var settledIn: String?

    /// The file record the ⓘ is showing, if any.
    @State private var inspecting: Hat?

    /// The message whose earlier versions are showing, by id.
    @State private var historyFor: String?

    /// The message a tap on a quote asked to be shown, until it has been
    /// scrolled to; and the one lit up for a moment once it is there.
    @State private var jumpTo: String?
    @State private var flashed: String?

    /// Incoming messages not yet scrolled into view, by id: the count on
    /// the "↓ N new" pill.
    @State private var unseen: Set<String> = []
    /// The unread ran past the oldest loaded message, so the count is a floor.
    @State private var unseenOverflow = false
    /// Whether the end of the transcript is on screen. A message arriving
    /// while it is not leaves the place being read and is counted instead.
    @State private var atBottom = true
    /// Rows inside the viewport now, by id.
    @State private var onScreen: Set<String> = []
    /// Moving to the divider: the bottom a thread first lays out at does
    /// not count as seen.
    @State private var landing = false
    /// The divider already moved to. On a phone the transcript appears
    /// before the pane has read the mark, so it lands at the end first and
    /// moves to the divider when the mark arrives — once per divider.
    @State private var landedOn: String?

    /// Translations made on this device, shown under their bubbles.
    @ObservedObject private var translations = MessageTranslations.shared

    /// The speaker's circle, and the gutter every bubble in their run
    /// is indented by. One constant so the two cannot drift apart and
    /// leave a run stepping sideways at its second message.
    private static let avatarSize: CGFloat = 30

    var body: some View {
        ScrollViewReader { proxy in
            ScrollView {
                // Not lazy. A lazy stack measures only the rows it has
                // realised and guesses the height of the rest from those;
                // a run of long messages makes the guess wrong, so a
                // `scrollTo` — to the end, or to the New messages divider —
                // lands past where the content really ends and the pane
                // shows blank until scrolling has realised enough rows. A
                // page is 50 messages, so laying all of them out is cheap,
                // and every offset is then exact.
                VStack(alignment: .leading, spacing: 10) {
                    if page.hasOlder {
                        Button("Load earlier messages", action: onLoadOlder)
                            .buttonStyle(.borderless)
                            .font(.caption)
                    }
                    ForEach(Array(page.messages.enumerated()), id: \.element.id) { index, message in
                        VStack(alignment: .leading, spacing: 10) {
                            if let anchor = markAnchor, message.id == anchor {
                                newMessagesDivider
                            }
                            pickable(message) {
                                if message.isWithdrawn {
                                    withdrawnRow(message)
                                } else {
                                    bubble(message, after: index > 0 ? page.messages[index - 1] : nil)
                                }
                            }
                        }
                        .onGeometryChange(for: Bool.self, of: isOnTranscriptScreen) { visible in
                            guard let id = message.id else { return }
                            if visible { rowAppeared(message) } else { onScreen.remove(id) }
                        }
                    }
                    if page.messages.isEmpty {
                        Text("Nothing said here yet.")
                            .font(.caption)
                            .foregroundStyle(.tertiary)
                            .padding(.vertical, 20)
                    }
                    Color.clear
                        .frame(height: 1)
                        .id(Self.bottomAnchor)
                        .onGeometryChange(for: Bool.self, of: isOnTranscriptScreen) { visible in
                            atBottom = visible
                            if visible, !landing { clearUnseen() }
                        }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(12)
            }
            .coordinateSpace(name: transcriptViewport)
            // A thread opens at its end, and stays pinned there as rows
            // change height (a translation arriving, an image loading)
            // while the end is on screen.
            .defaultScrollAnchor(.bottom)
            // One scroll view per thread, so none carries the previous
            // transcript's offset into the next.
            .id(conversation.id)
            // The newest message, not the count: loading *earlier* pages
            // grows the list too, and yanking the view to the bottom
            // there would undo what the user just asked for.
            .onChange(of: newestId, initial: true) { _, _ in
                follow(proxy)
            }
            .onChange(of: conversation.id) { _, _ in
                follow(proxy)
            }
            .onChange(of: newMark) { _, _ in
                if let anchor = markAnchor, landedOn != anchor { land(proxy) }
            }
            .overlay(alignment: .bottomTrailing) {
                if !unseen.isEmpty {
                    Button {
                        scrollToBottom(proxy)
                        clearUnseen()
                    } label: {
                        Text(unseenOverflow ? "↓ \(unseen.count)+ new" : "↓ \(unseen.count) new")
                            .font(.callout)
                            .foregroundStyle(.white)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 6)
                            .background(Capsule().fill(Color.accentColor))
                            .shadow(radius: 1)
                    }
                    .buttonStyle(.plain)
                    .padding(10)
                }
            }
            .onChange(of: jumpTo) { _, target in
                guard let target else { return }
                withAnimation { proxy.scrollTo(String?.some(target), anchor: .center) }
                jumpTo = nil
                flashed = target
                Task {
                    try? await Task.sleep(for: .seconds(1.5))
                    if flashed == target { withAnimation { flashed = nil } }
                }
            }
        }
        .background(Color(NSColor.textBackgroundColor))
        .clipShape(RoundedRectangle(cornerRadius: 10))
        .sheet(item: $inspecting) { hat in
            HatDetailSheet(session: session, hat: hat) { inspecting = nil }
        }
        .modifier(TranslationHost(store: translations))
    }

    /// What the user thinks of as "the latest message" — a new one sent
    /// or received changes this; a status flipping to Sent does not.
    private var newestId: String? {
        page.messages.last?.id
    }

    // MARK: - new messages

    /// The divider's message, when the pane's mark is for this thread and
    /// the message is on the page.
    private var markAnchor: String? {
        guard let newMark, newMark.conversationId == conversation.id else { return nil }
        return newMark.anchorId
    }

    private var newMessagesDivider: some View {
        HStack(spacing: 8) {
            Rectangle().fill(Color.accentColor).frame(height: 1)
            Text("New messages")
                .font(.caption)
                .foregroundStyle(Color.accentColor)
                .fixedSize()
            Rectangle().fill(Color.accentColor).frame(height: 1)
        }
        .padding(.horizontal, 8)
    }

    /// The newest message changed, or the thread did. Landing in a thread
    /// goes to its divider when it has one; after that, a message sent or
    /// arriving while the end is on screen is followed, and one arriving
    /// while the user reads further up is counted on the pill.
    private func follow(_ proxy: ScrollViewProxy) {
        guard settledIn == conversation.id else {
            land(proxy)
            return
        }
        guard let newest = page.messages.last else { return }
        if atBottom || newest.isOutgoing(from: session.liveFid) {
            scrollToBottom(proxy)
        } else if let id = newest.id {
            unseen.insert(id)
        }
    }

    private func land(_ proxy: ScrollViewProxy) {
        unseen = []
        unseenOverflow = false
        guard let anchor = markAnchor, let newMark,
              page.messages.contains(where: { $0.id == anchor })
        else {
            scrollToBottom(proxy)
            return
        }
        let id = conversation.id
        landing = true
        landedOn = anchor
        settledIn = id
        Task { @MainActor in
            // After this layout pass, so the divider's row exists. When
            // everything after it fits, the scroll stops at the end. The
            // wait lets the rows report whether they are on screen.
            proxy.scrollTo(String?.some(anchor), anchor: .top)
            try? await Task.sleep(for: .milliseconds(150))
            guard settledIn == id else { return }
            landing = false
            if atBottom { return }
            unseen = Set(newMark.ids).subtracting(onScreen)
            unseenOverflow = newMark.overflow && !unseen.isEmpty
        }
    }

    private func rowAppeared(_ message: ImMessage) {
        guard let id = message.id else { return }
        onScreen.insert(id)
        guard !landing, unseen.remove(id) != nil, unseen.isEmpty else { return }
        unseenOverflow = false
    }

    private func clearUnseen() {
        unseen = []
        unseenOverflow = false
    }

    private func scrollToBottom(_ proxy: ScrollViewProxy) {
        // The row that triggered this isn't laid out yet
        // on the turn the page changes, so the scroll is asked for once
        // that layout pass is behind us.
        let id = conversation.id
        Task { @MainActor in
            if settledIn == id {
                withAnimation(.easeOut(duration: 0.2)) {
                    proxy.scrollTo(Self.bottomAnchor, anchor: .bottom)
                }
            } else {
                proxy.scrollTo(Self.bottomAnchor, anchor: .bottom)
                settledIn = id
            }
        }
    }

    // MARK: - bubbles

    /// The FID behind an incoming message.
    ///
    /// A P2P message that arrived without a `senderId` can only have
    /// come from the one party the thread is with, so the thread's own
    /// target stands in. A group message cannot be repaired that way:
    /// the target of a room, a team or a square is a room id or a txid,
    /// and handing one of those to ``AvatarMaker`` would composite a
    /// face out of a transaction. Nil, and the row draws the neutral
    /// stand-in instead.
    private func senderFid(of message: ImMessage) -> String? {
        if let sender = message.senderId, !sender.isEmpty { return sender }
        return conversation.type == .p2p ? conversation.targetId : nil
    }

    /// How long a silence ends a run. Past this, the next message is a
    /// fresh remark rather than the same breath, and it gets its own
    /// face and name.
    ///
    /// **Not only a tidiness rule.** Without it a run has no upper
    /// bound: five messages sent across two days from one person are
    /// one run, so the four after the first are anonymous, and a
    /// transcript scrolled back to them shows nobody at all. Fifteen
    /// minutes is the usual chat-app figure and it does the job here —
    /// consecutive typing stays grouped, and coming back later does not.
    private static let runGap: Int64 = 15 * 60 * 1000

    /// Whether this message starts a new speaker's run, and so earns a
    /// face and a name of its own.
    private func opens(
        _ message: ImMessage, mine: Bool, sender: String?, after previous: ImMessage?
    ) -> Bool {
        guard let previous else { return true }
        if previous.isOutgoing(from: session.liveFid) != mine { return true }
        if senderFid(of: previous) != sender { return true }
        // An unstamped message cannot be shown to be *close* to the one
        // before it, so it is not assumed to be: it opens a run. The
        // cost of being wrong is a repeated avatar; the cost the other
        // way is a bubble with no attribution at all.
        guard let then = previous.timestamp, let now = message.timestamp else { return true }
        return now - then > Self.runGap
    }

    private func bubble(_ message: ImMessage, after previous: ImMessage?) -> some View {
        let mine = message.isOutgoing(from: session.liveFid)
        let sender = senderFid(of: message)
        // One person saying three things in a row is one person. Only
        // the first of a run is badged and given a face; the rest are
        // indented to the same place, so a P2P transcript does not turn
        // into a column of the same avatar repeated forty times while a
        // room still names every change of speaker.
        let opensRun = opens(message, mine: mine, sender: sender, after: previous)
        return HStack(alignment: .top, spacing: 8) {
            if mine {
                Spacer(minLength: 40)
            } else if opensRun {
                // Every flavour, including P2P. The thread header names
                // the one person a P2P chat is with, but a transcript
                // read from the middle — scrolled back, or glanced at
                // after switching threads — has no header in view, and
                // the face is the fastest answer to "whose words are
                // these" that a screen can give.
                // The face is also the way in: a transcript is where
                // you most often want to know who a stranger *is*, and
                // clicking the one thing already identifying them is
                // the gesture that needs no explaining.
                Button { inspectFid(sender ?? "") } label: {
                    FidAvatarView(
                        fid: sender ?? "",
                        size: Self.avatarSize,
                        isNobody: sender.map(names.isNobody) ?? false
                    )
                }
                .buttonStyle(.plain)
                .disabled(sender == nil)
                .help("Show this FID's details, standing and ratings")
                // A long press on a face in a group, the usual way to
                // name its owner in a reply.
                .contextMenu {
                    if let sender {
                        if let onMention {
                            Button { onMention(sender) } label: { Label("Mention", systemImage: "at") }
                        }
                        Button("Show FID details") { inspectFid(sender) }
                    }
                }
            } else {
                Color.clear.frame(width: Self.avatarSize, height: 1)
            }
            VStack(alignment: mine ? .trailing : .leading, spacing: 3) {
                if !mine, opensRun, let sender {
                    HStack(spacing: 6) {
                        ChatIdentityTag(
                            fid: sender,
                            cid: names.cid(of: sender) ?? message.senderName,
                            tint: style.tint
                        )
                        // Who the user knows the sender as, beside the tag
                        if let label = names.contactLabel(of: sender) {
                            Text(label)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                    }
                    .contextMenu {
                        if let onMention {
                            Button { onMention(sender) } label: { Label("Mention", systemImage: "at") }
                        }
                        Button("Show FID details") { inspectFid(sender) }
                    }
                }
                VStack(alignment: .leading, spacing: 5) {
                    if let quoted = message.replyToId, !quoted.isEmpty {
                        quote(of: quoted, mine: mine)
                    }
                    body(of: message)
                }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 7)
                    .background(
                        RoundedRectangle(cornerRadius: 12)
                            .fill(mine ? style.tint.opacity(0.18)
                                       : Color(NSColor.controlBackgroundColor))
                    )
                    // A message that names us, outlined so it is found
                    // when scrolling back through a busy group.
                    .overlay {
                        if mentionsMe(message) {
                            RoundedRectangle(cornerRadius: 12)
                                .strokeBorder(style.tint, lineWidth: 1.5)
                        }
                    }
                    .overlay {
                        if let id = message.id, flashed == id {
                            RoundedRectangle(cornerRadius: 12)
                                .fill(style.tint.opacity(0.25))
                                .allowsHitTesting(false)
                        }
                    }
                    .contextMenu { messageMenu(message, mine: mine) }
                if let state = translations.state(of: message) {
                    TranslationRow(state: state) { translations.hide(message) }
                }
                HStack(spacing: 4) {
                    if let time = message.timestamp {
                        Text(ChatFormat.shortTime.string(from: Date(timeIntervalSince1970: Double(time) / 1000)))
                    }
                    if message.isEdited, let history = message.editHistory, !history.isEmpty {
                        Button("edited") { historyFor = message.id }
                            .buttonStyle(.borderless)
                            .font(.caption2)
                            .pointingHand()
                            .help("Show what this message said before")
                            .popover(isPresented: Binding(
                                get: { historyFor != nil && historyFor == message.id },
                                set: { if !$0 { historyFor = nil } }
                            )) {
                                EditHistoryView(message: message, history: history)
                            }
                    }
                    if mine { statusLabel(message) }
                    // Visible, not only on right-click: a right-click on
                    // selectable text opens the text's own menu instead.
                    // Always there: any message can be deleted from this Mac.
                    Menu { messageMenu(message, mine: mine) } label: {
                        Image(systemName: "ellipsis.circle")
                            .font(.caption2)
                            .foregroundStyle(.tertiary)
                    }
                    // A plain button, not `.borderlessButton`: that one is
                    // drawn as a native pop-up that picks its own colour,
                    // so it ignored the grey the time beside it is in.
                    .menuStyle(.button)
                    .buttonStyle(.plain)
                    .menuIndicator(.hidden)
                    .fixedSize()
                    .help(mine ? "Reply, copy, edit, withdraw or delete — editing and withdrawing are possible for 10 minutes after sending"
                               : "Reply, copy or delete")
                    if !mine, message.status == .imported {
                        // Live messages are signed by their author and
                        // checked on arrival; a history file carries no
                        // signatures, so who wrote these rests on whoever
                        // shared the file.
                        Label("Unverified", systemImage: "questionmark.circle")
                            .help("Imported from shared history. History carries no signatures, so the sender shown can't be proven.")
                    }
                }
                .font(.caption2)
                .foregroundStyle(.tertiary)
            }
            if !mine { Spacer(minLength: 40) }
        }
    }

    /// The right-click menu on a bubble. Edit and Withdraw appear only on
    /// our own messages, and only inside the window; the service checks
    /// again when one is chosen, since a menu can stay open past it.
    @ViewBuilder
    private func messageMenu(_ message: ImMessage, mine: Bool) -> some View {
        if canReply(message) {
            Button { onReply(message) } label: {
                Label("Reply", systemImage: "arrowshape.turn.up.left")
            }
        }
        if let copy = copyable(message) {
            Button(copy.label) {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(copy.text, forType: .string)
            }
        }
        if let words = translatable(message) {
            if translations.isShown(message) {
                Button("Hide Translation") { translations.hide(message) }
            } else {
                Button { translations.translate(message, text: words) } label: {
                    Label("Translate", systemImage: "translate")
                }
            }
        }
        if canForward(message) {
            Button { onForward([message]) } label: {
                Label("Forward…", systemImage: "arrowshape.turn.up.right")
            }
            Button("Select…") { onSelect(message) }
        }
        if mine, session.chat.canAmend(message, as: session.liveFid) {
            amendItems(message)
        }
        Divider()
        Button("Delete for Me…", role: .destructive) { onDeleteForMe(message) }
    }

    /// The words Translate works on: a readable text message's, as Copy
    /// takes them. Nil where the system cannot translate.
    private func translatable(_ message: ImMessage) -> String? {
        guard MessageTranslations.isAvailable, message.contentType == .text, !message.isSealed,
              let copy = copyable(message) else { return nil }
        return copy.text
    }

    /// What Copy puts on the pasteboard: a text message's text, or a file
    /// share's HAT JSON. Nothing for a sealed row, and nothing for a nobody's
    /// file card, which is never drawn as something to act on.
    private func copyable(_ message: ImMessage) -> (label: String, text: String)? {
        guard !message.isWithdrawn, let content = message.content, !content.isEmpty else { return nil }
        switch message.contentType {
        case .text:
            return (String(localized: "Copy"), announcement(in: message) ?? content)
        case .hat:
            let fromNobody = !message.isOutgoing(from: session.liveFid)
                && senderFid(of: message).map(names.isNobody) == true
            return fromNobody ? nil : (String(localized: "Copy HAT JSON"), content)
        default:
            return nil
        }
    }

    /// Whether a message can be forwarded from here: ``MessageForward``'s rules,
    /// and not a nobody's file or voice, which is never drawn as something to
    /// act on.
    func canForward(_ message: ImMessage) -> Bool {
        guard let id = message.id, !id.isEmpty, MessageForward.isForwardable(message) else { return false }
        let fromNobody = !message.isOutgoing(from: session.liveFid)
            && senderFid(of: message).map(names.isNobody) == true
        return !(fromNobody && message.contentType != .text)
    }

    /// A row as drawn while picking messages to forward: a tick in front, and
    /// the whole row one click target, so a click picks it rather than opening
    /// a file or a link inside it. Rows that cannot be forwarded are dimmed
    /// and do nothing.
    @ViewBuilder
    private func pickable<Row: View>(_ message: ImMessage, @ViewBuilder _ row: () -> Row) -> some View {
        if let picked {
            let can = canForward(message)
            let on = message.id.map(picked.contains) ?? false
            HStack(alignment: .center, spacing: 8) {
                Image(systemName: on ? "checkmark.circle.fill" : (can ? "circle" : "circle.slash"))
                    .foregroundStyle(on ? AnyShapeStyle(style.tint) : AnyShapeStyle(.tertiary))
                row().allowsHitTesting(false)
            }
            .opacity(can ? 1 : 0.45)
            .background(RoundedRectangle(cornerRadius: 12).fill(on ? style.tint.opacity(0.08) : .clear))
            .contentShape(Rectangle())
            .onTapGesture { if can { onTogglePick(message) } }
        } else {
            row()
        }
    }

    /// Whether a message can be quoted: one that has been named (a reply
    /// points at the id) and can be read, so the quote has something to show.
    private func canReply(_ message: ImMessage) -> Bool {
        guard let id = message.id, !id.isEmpty, !message.isWithdrawn, !message.isSealed else { return false }
        switch message.contentType {
        case .text, .hat, .stream, .voice, .forward: return true
        default: return false
        }
    }

    // MARK: - quotes and mentions

    /// The quoted message, from the page on screen or else the store: a
    /// reply can come long after what it answers.
    private func original(_ id: String) -> ImMessage? {
        if let shown = page.messages.first(where: { $0.id == id }) { return shown }
        return (try? session.messages.get(messageId: id, in: conversation.id)) ?? nil
    }

    /// Who wrote the quoted message and the start of what they wrote,
    /// above the reply. A tap goes to the original when it is on the page.
    private func quote(of id: String, mine: Bool) -> some View {
        let quoted = original(id)
        let author: String? = quoted.map { q in
            if q.isOutgoing(from: session.liveFid) { return String(localized: "You") }
            return senderFid(of: q).map { names.label(for: $0) } ?? String(localized: "Someone")
        }
        let text: String
        if let quoted {
            text = quoted.isWithdrawn ? String(localized: "Message withdrawn")
                : quoted.contentType == .text ? (quoted.content ?? "")
                : (Conversation.preview(for: quoted) ?? "")
        } else {
            text = String(localized: "The original message is not on this device.")
        }
        let onPage = page.messages.contains { $0.id == id }
        return HStack(alignment: .top, spacing: 6) {
            RoundedRectangle(cornerRadius: 1.5)
                .fill(style.tint)
                .frame(width: 3)
            VStack(alignment: .leading, spacing: 1) {
                if let author {
                    Text(author)
                        .font(.caption.bold())
                        .foregroundStyle(style.tint)
                        .lineLimit(1)
                }
                Text(text)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
                    .truncationMode(.tail)
            }
        }
        .fixedSize(horizontal: false, vertical: true)
        .padding(.vertical, 4)
        .padding(.horizontal, 6)
        .background(RoundedRectangle(cornerRadius: 6).fill(Color.primary.opacity(0.06)))
        .contentShape(Rectangle())
        .onTapGesture { if onPage { jumpTo = id } }
        .accessibilityAddTraits(onPage ? .isButton : [])
    }

    /// What `message` announces, when it is an announcement from somebody
    /// who may post one.
    private func announcement(in message: ImMessage) -> String? {
        guard !announcers.isEmpty, let sender = senderFid(of: message), announcers.contains(sender),
              Announcements.isAnnouncement(message)
        else { return nil }
        return Announcements.body(of: message.content)
    }

    /// Whether this message's text names the live identity after an `@`.
    private func mentionsMe(_ message: ImMessage) -> Bool {
        Mentions.mentions(message, fid: session.liveFid, cid: myCid)
    }

    /// A text message's words, with each `@` of somebody known drawn in
    /// the flavour's colour.
    private func textWithMentions(_ content: String) -> Text {
        guard conversation.type != .p2p, content.contains("@") else { return Text(content) }
        let known = Set(names.cids.values)
        return Text(Mentions.highlighted(content, tint: style.tint) { name in
            name == session.liveFid || name == myCid || known.contains(name)
                || (name.count == 34 && name.hasPrefix("F"))
        })
    }

    @ViewBuilder
    private func amendItems(_ message: ImMessage) -> some View {
        // An announcement is withdrawn and posted again rather than edited:
        // members may already have confirmed what it said.
        if MessageAmend.isEditable(message), announcement(in: message) == nil {
            Button("Edit") { onEdit(message) }
        }
        Button("Withdraw…", role: .destructive) { onWithdraw(message) }
    }

    /// A message its author withdrew: a centred line where the bubble was.
    private func withdrawnRow(_ message: ImMessage) -> some View {
        let mine = message.isOutgoing(from: session.liveFid)
        let who: String
        if mine {
            who = String(localized: "You withdrew a message")
        } else if conversation.type == .p2p {
            who = String(localized: "Message withdrawn")
        } else {
            let fid = senderFid(of: message) ?? ""
            who = String(localized: "\(names.cid(of: fid) ?? fid.elidingMiddle()) withdrew a message")
        }
        let when = message.timestamp.map {
            " · " + ChatFormat.shortTime.string(from: Date(timeIntervalSince1970: Double($0) / 1000))
        } ?? ""
        return Text(who + when)
            .font(.caption)
            .foregroundStyle(.secondary)
            .frame(maxWidth: .infinity, alignment: .center)
    }

    @ViewBuilder
    private func body(of message: ImMessage) -> some View {
        // Anyone on earth can have written what a nobody sends, so its
        // interactive cards — a file offer, a voice note — are never
        // drawn as something to click. Text stays readable. See NOBODY_SPEC.md.
        let fromNobody = !message.isOutgoing(from: session.liveFid)
            && senderFid(of: message).map(names.isNobody) == true
        if fromNobody && (message.contentType == .voice || message.contentType == .hat) {
            Text(NobodyText.contentHidden)
                .font(.caption)
                .foregroundStyle(NobodyMark.color)
        } else if message.isSealed {
            sealedBubble(message)
        } else if message.contentType == .call, message.type == .room || message.type == .team,
                  let signal = message.content.flatMap(MeetingSignal.fromJson) {
            // A meeting's card (VOICE_SPEC §3.3): join it from here while it runs.
            MeetingCardView(signal: signal)
        } else if message.contentType == .game {
            GameCardView(session: session, challenge: message, names: names, onOpen: onOpenGame)
        } else if message.contentType == .call {
            // A call record, not something anybody said (VOICE_SPEC §10).
            Label(CallText.describe(message.content), systemImage: "phone")
                .font(.callout)
                .foregroundStyle(.secondary)
        } else if message.contentType == .voice {
            // Before the `content` branch, because a voice note's
            // content is its metadata JSON — showing that to the user is
            // showing them the plumbing.
            voiceBubble(message)
        } else if message.contentType == .hat, let offer = session.fileShare.offer(in: message) {
            fileBubble(offer, message: message)
        } else if let text = announcement(in: message) {
            VStack(alignment: .leading, spacing: 4) {
                Label("Announcement", systemImage: "megaphone.fill")
                    .font(.caption.bold())
                    .foregroundStyle(style.tint)
                textWithMentions(text).textSelection(.enabled)
            }
        } else if let content = message.content {
            textWithMentions(content).textSelection(.enabled)
        } else {
            Text(Conversation.preview(for: message) ?? "")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }

    /// A row we could not open: which era of the conversation it belongs
    /// to, and the one action that can change that.
    ///
    /// **The button is the point.** Until now this was a sentence and
    /// nothing else, so a user who could not read a message had to notice
    /// the key was missing, find the thread menu, pick members by hand and
    /// know which version to name. The version is right here on the row,
    /// so the row can ask for it.
    ///
    /// It is a visible button rather than a tap on the bubble: a mystery
    /// click target beside text you cannot read is worse than a mystery,
    /// and the copy-on-click convention belongs to FIDs and status
    /// messages, not to bubbles.
    @ViewBuilder
    private func sealedBubble(_ message: ImMessage) -> some View {
        let missing = missingVersion(of: message)
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 4) {
                Image(systemName: "lock.slash")
                Text(sealedNote(for: message))
            }
            .font(.caption)
            .foregroundStyle(.secondary)

            if let missing {
                Button {
                    onAskForKey(missing)
                } label: {
                    Label(askTitle(for: missing), systemImage: "questionmark.key.filled")
                        .font(.caption)
                }
                .buttonStyle(.link)
                .disabled(waiting(for: missing) != nil)
                .help(askHelp(for: missing))
            }
        }
    }

    /// The version this row needs and this device does not hold, or nil
    /// when there is nothing to ask for — a P2P row, or a key that is
    /// here and simply does not open this body.
    private func missingVersion(of message: ImMessage) -> Int64? {
        guard message.type == .team || message.type == .room,
              let entityId = message.targetId, !entityId.isEmpty,
              let version = message.symkeyVersion,
              version >= SymkeyStore.minimumVersion,
              (try? session.symkeys.has(entityId: entityId, version: version)) == false
        else { return nil }
        return version
    }

    /// When this question may be put to anybody again, or nil when it may
    /// be put now.
    ///
    /// Shown rather than enforced silently: the courier asks the sender by
    /// itself as soon as the row is filed (FIMP §7.4), so by the time a
    /// user reads it the question has usually *already* been asked, and a
    /// button that quietly did nothing would read as broken. The cooldown
    /// is per person, so this is an approximation for one row's chrome —
    /// the sheet gates each member exactly when it sends.
    private func waiting(for version: Int64) -> Date? {
        guard !conversation.targetId.isEmpty,
              let ask = try? session.keyAsks.ask(
                  entityId: conversation.targetId, version: version
              ),
              !ask.askedFids.isEmpty
        else { return nil }
        let readyAt = Date(
            timeIntervalSince1970: Double(ask.lastAskedAt) / 1000 + KeyAsksStore.cooldown
        )
        return readyAt > Date() ? readyAt : nil
    }

    private func askTitle(for version: Int64) -> String {
        if let until = waiting(for: version) {
            let seconds = max(1, Int(until.timeIntervalSinceNow.rounded(.up)))
            return String(localized: "Asked just now — again in \(String(seconds))s")
        }
        return String(localized: "Ask for this symkey…")
    }

    private func askHelp(for version: Int64) -> String {
        let held = (try? session.symkeys.versions(for: conversation.targetId)) ?? []
        let withTime = SymkeyVersionText.needsTime(version, among: held + [version])
        return String(localized: "Asks the members for \(SymkeyVersionText.inProse(version, withTime: withTime)).")
    }

    /// Why a row is still locked, said only as far as we actually know.
    ///
    /// A group row names a symkey version, so the store can be asked
    /// whether that version is here — and the two answers mean opposite
    /// things to whoever is reading. Missing is a key to go and ask a
    /// member for. Present is not: the key arrived and this row did not
    /// open under it, which is a fault on this device, and telling the
    /// user to ask for the key again would send them round a loop that
    /// cannot end.
    ///
    /// A P2P row is sealed to a prikey rather than a symkey, so there is
    /// no version and nothing to look up.
    private func sealedNote(for message: ImMessage) -> String {
        guard message.type == .team || message.type == .room,
              let entityId = message.targetId, !entityId.isEmpty,
              let version = message.symkeyVersion
        else { return String(localized: "Sealed — this identity holds no key that opens it") }

        // A version is a mint time, so this says *when*, not `v1789813689`.
        // The era is what a reader can act on: it tells them who was in
        // the conversation then, and therefore who to ask.
        let versions = (try? session.symkeys.versions(for: entityId)) ?? []
        let named = SymkeyVersionText.inProse(
            version, withTime: SymkeyVersionText.needsTime(version, among: versions + [version])
        )
        let held = (try? session.symkeys.has(entityId: entityId, version: version)) ?? false
        return held
            ? String(localized: "Sealed with \(named) — that key is here but does not open this")
            : String(localized: "Sealed with \(named) — not held here")
    }

    /// A voice note: play it, and see how long it is.
    ///
    /// The audio is *in* the message — a short note travels inline — so
    /// there is nothing to fetch and no offer to accept. A long note
    /// went to DISK instead and arrives as a file share, which is why
    /// there is no download button here.
    @ViewBuilder
    private func voiceBubble(_ message: ImMessage) -> some View {
        let meta = VoiceNote.meta(in: message)
        let id = message.id ?? ""
        let playing = player.playingId == id

        if let audio = message.data, !audio.isEmpty {
            HStack(spacing: 8) {
                Button {
                    player.toggle(id: id, data: audio)
                } label: {
                    Image(systemName: playing ? "pause.circle.fill" : "play.circle.fill")
                        .font(.title2)
                }
                .buttonStyle(.borderless)
                .help(playing ? "Stop" : "Play this voice note")

                ChatTrack(fraction: playing ? player.progress : 0, width: 90, color: style.tint)

                Text(VoiceNote.formatDuration(meta?.durationMs ?? 0))
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
        } else {
            // Metadata but no audio: a note whose payload was dropped
            // somewhere between the sender and the store. Say so rather
            // than drawing a play button that does nothing.
            Label("Voice note — the audio didn't arrive", systemImage: "mic.slash")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }

    /// A shared file: what it is, and the one action that applies.
    ///
    /// The bubble itself is the action — click it to open the file, or
    /// to fetch it first if it isn't here yet. That is what every chat
    /// app trains the hand to do, and it leaves the row with one
    /// obvious thing to click instead of a label and a button
    /// competing for the same meaning.
    ///
    /// The ⓘ carries everything the row deliberately does not say: the
    /// DID, where the bytes are, what the sender described it as.
    private func fileBubble(_ offer: FileShareService.Offer, message: ImMessage) -> some View {
        let state = offer.isDownloaded ? nil : downloads[offer.hatId]
        let running: Int64? = if case .running(let received) = state { received } else { nil }
        let failure: String? = if case .failed(let reason) = state { reason } else { nil }

        return VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 8) {
                Button {
                    if let url = offer.localURL {
                        FileOpening.open(url, named: offer.name)
                    } else if running == nil {
                        onDownload(message)
                    }
                } label: {
                    HStack(spacing: 8) {
                        Group {
                            if running != nil {
                                ProgressView().controlSize(.small)
                            } else {
                                Image(systemName: offer.isDownloaded ? "doc.fill" : "arrow.down.doc")
                                    .font(.title3)
                            }
                        }
                        .frame(width: 22)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(offer.name).lineLimit(1).truncationMode(.middle)
                            if let received = running {
                                downloadProgress(received: received, size: offer.size)
                            } else {
                                HStack(spacing: 6) {
                                    if let size = offer.size {
                                        Text(Self.bytes(size))
                                    }
                                    Text(offer.isDownloaded ? "Click to open"
                                         : failure != nil ? "Click to retry" : "Click to download")
                                    if !offer.hasKey {
                                        Text("no key — only fetchable if public")
                                    }
                                }
                                .font(.caption2)
                                .foregroundStyle(.tertiary)
                            }
                        }
                    }
                    // Without this the gaps between icon and text are dead
                    // space, and half the bubble would not answer a click.
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .pointingHand()
                .help(offer.isDownloaded
                      ? "Open \(offer.name) in the app that reads it"
                      : running != nil ? "Fetching \(offer.name)…"
                      : "Fetch \(offer.name) to this Mac")
                .contextMenu {
                    if let url = offer.localURL {
                        Button("Show in Finder") { FileOpening.reveal(url, named: offer.name) }
                    }
                    Button("Copy data id") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(offer.hatId, forType: .string)
                    }
                }

                Button { inspecting = offer.hat } label: {
                    Image(systemName: "info.circle")
                }
                .buttonStyle(.borderless)
                .pointingHand()
                .help("What this file record says — its data id, size and where the bytes are")
            }

            // Outside the card's button, so a click copies the reason
            // instead of retrying.
            if let failure {
                CopyableText(String(localized: "Download failed: \(failure)"), font: .caption2, color: .red)
                    .lineLimit(3)
                    .padding(.leading, 30)
            }
        }
    }

    /// The bar and the count under a file that is on its way. With no
    /// size in the record there is nothing to measure against, so the
    /// count is all it shows.
    @ViewBuilder
    private func downloadProgress(received: Int64, size: Int64?) -> some View {
        HStack(spacing: 6) {
            if let size, size > 0 {
                // The wire carries ciphertext, which runs a little past
                // the plaintext size the record gives.
                let fraction = min(Double(received) / Double(size), 1)
                ChatTrack(fraction: fraction, width: 110, color: style.tint)
                Text("\(Int(fraction * 100))% of \(Self.bytes(size))")
            } else {
                Text(received > 0 ? "Downloading \(Self.bytes(received))…" : "Downloading…")
            }
        }
        .font(.caption2.monospacedDigit())
        .foregroundStyle(.secondary)
    }

    private static func bytes(_ count: Int64) -> String {
        ByteCountFormatter.string(fromByteCount: count, countStyle: .file)
    }

    /// The delivery state, told straight. "Sent" means the DOCK took it
    /// and nothing more — a checkmark claiming the recipient has it would
    /// be a claim this route cannot make.
    @ViewBuilder
    private func statusLabel(_ message: ImMessage) -> some View {
        switch message.status {
        case .pending, .none:
            Label("Queued", systemImage: "clock")
                .help("Sealed and waiting in the outbox. It goes out on the next send.")
        case .sent:
            Label("Sent", systemImage: "checkmark")
                .help("Parked at their DOCK. They have it when they next collect.")
        case .delivered:
            Label("Delivered", systemImage: "checkmark.circle")
        case .read:
            Label("Read", systemImage: "checkmark.circle.fill")
        case .failed:
            Menu {
                Button("Resend") { onResend(message) }
                if message.contentType == .text, message.content?.isEmpty == false, !message.isSealed {
                    Button("Edit") { onEditUnsent(message) }
                }
                Button("Delete", role: .destructive) { onDiscardUnsent(message) }
            } label: {
                Label("Failed", systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .fixedSize()
            .help("Not sent. Click to resend, edit or delete it.")
        case .quarantined:
            Label("Held", systemImage: "hand.raised")
                .help("Held as a message request — it is not in a conversation yet.")
        case .imported:
            Label("Imported · unverified", systemImage: "tray.and.arrow.down")
                .help("Imported from shared history. History carries no signatures, so it can't be proven who wrote it.")
        }
    }
}

/// Where one chat file's fetch stands while it is not finished. A
/// finished one needs no entry: the card reads that off the store.
enum ChatFileDownload: Equatable {
    case running(received: Int64)
    case failed(String)
}

/// The one bar shape playback progress, the recording level and a chat
/// file's download are drawn with.
struct ChatTrack: View {
    let fraction: Double
    let width: CGFloat
    let color: Color

    var body: some View {
        ZStack(alignment: .leading) {
            Capsule().fill(Color.secondary.opacity(0.25))
            Capsule().fill(color)
                .frame(width: width * max(0, min(1, fraction)))
        }
        .frame(width: width, height: 5)
    }
}


/// One meeting's card in a Room or Team chat: its title and, from the board,
/// whether it still runs. Join is the only thing to do with it.
private struct MeetingCardView: View {
    @Environment(AppState.self) private var appState
    let signal: MeetingSignal
    @State private var error: String?

    var body: some View {
        let meetings = appState.meetingCenter
        let _ = meetings.cardsRevision // redraw when a card changes
        let known = meetings.board?.get(signal.meetingId)
        let here = meetings.isActive && meetings.meeting?.meetingId == signal.meetingId
        VStack(alignment: .leading, spacing: 6) {
            Label(signal.title.map { "Voice meeting: \($0)" } ?? "Voice meeting", systemImage: "person.3.fill")
                .font(.callout.bold())
            if known?.invited == true {
                Text("Only invited members").font(.caption).foregroundStyle(.secondary)
            }
            if let m = known, m.ended {
                Text(m.duration > 0 ? "Ended · \(CallText.formatDuration(m.duration))" : "Ended")
                    .font(.caption).foregroundStyle(.secondary)
            } else if known == nil {
                Text("This device cannot join it.").font(.caption).foregroundStyle(.secondary)
            } else {
                Button(here ? "Show" : "Join") {
                    Task { error = await meetings.join(meetingId: signal.meetingId) }
                }
                .buttonStyle(.borderedProminent)
                .disabled(!here && meetings.isActive)
            }
            if let error {
                CopyableText(error).font(.caption).foregroundStyle(.red)
            }
        }
        .task(id: signal.meetingId) {
            // A card that still looks live checks its relay now and then (§8).
            while !Task.isCancelled {
                meetings.recheckCard(signal.meetingId)
                try? await Task.sleep(nanoseconds: 60_000_000_000)
            }
        }
    }
}

/// The earlier versions of an edited message, newest first.
private struct EditHistoryView: View {
    let message: ImMessage
    let history: [ImMessage.Edition]

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Earlier versions").font(.headline)
            version(String(localized: "Now"), at: message.editedAt, message.content)
            ForEach(Array(history.enumerated().reversed()), id: \.offset) { _, v in
                version(v.editId == nil ? String(localized: "Original") : String(localized: "Edited"), at: v.at, v.content)
            }
        }
        .padding(14)
        .frame(minWidth: 240, maxWidth: 380, alignment: .leading)
    }

    private func version(_ label: String, at: Int64?, _ text: String?) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label + (at.map { " · " + ChatFormat.shortTime.string(from: Date(timeIntervalSince1970: Double($0) / 1000)) } ?? ""))
                .font(.caption)
                .foregroundStyle(.secondary)
            Text(text ?? "").textSelection(.enabled)
        }
    }
}

/// Where the new part of a thread began when it was opened: the oldest of
/// the unread incoming messages at its end. Our own replies between them do
/// not end the run. Kept until the thread is closed — it marks where the new
/// part began, not what is still unread.
struct NewMessagesMark: Equatable {
    let conversationId: String
    /// The message the divider sits above; nil when nothing was new.
    let anchorId: String?
    /// The new incoming messages, newest first.
    let ids: [String]
    /// The unread ran past the oldest loaded message: there may be more.
    let overflow: Bool

    static func find(in page: MessagesStore.Page, conversationId: String, me: String) -> NewMessagesMark {
        var ids: [String] = []
        var reachedStart = true
        for message in page.messages.reversed() {
            if message.isOutgoing(from: me) { continue }
            guard message.unread == true else {
                reachedStart = false
                break
            }
            if let id = message.id { ids.append(id) }
        }
        return NewMessagesMark(
            conversationId: conversationId,
            anchorId: ids.last,
            ids: ids,
            overflow: !ids.isEmpty && reachedStart && page.hasOlder
        )
    }
}
