import SwiftUI
import FCDomain
import FCUI

/// The landing pane: what happened while you were away, and what still
/// needs you.
///
/// **The balance used to live here.** It moved into ``PaneHeader``,
/// where it is visible from every pane instead of only this one, and it
/// arrives with the rest of the FID's on-chain stats in a single
/// `base.freerByIds` call. That left this pane free to answer the
/// question a landing screen should answer — *what is waiting for me* —
/// which is Android's home grid of badge counts, rearranged for a window
/// that has a sidebar doing the navigating.
///
/// Four sections, in the order you would want them:
///
///   - **Attention.** Unread counts per surface, each hiding at zero and
///     each a link into the pane that owns it. All read from local
///     stores, so this paints instantly and is correct offline.
///   - **Pending.** Cashes a broadcast Send has touched but the chain has
///     not confirmed. The recover button on a `pendingSpend` row un-marks
///     it so the cash is selectable again — used when a Send never
///     confirms.
///   - **Recent activity.** The last few transactions, grouped per txid
///     so one Send is one row rather than an input and a change output.
///   - **Latest news.** The head of the chain-wide feed.
///
/// Every section is cache-first: it paints from the per-identity store
/// and *then* refreshes. A landing pane that blocks on the network is a
/// landing pane that feels broken every time the server is slow.
struct OverviewView: View {
    @Environment(\.inspectFid) private var inspectFid
    @Environment(AppState.self) private var appState
    let session: ActiveSession

    @State private var loading: Bool = false
    @State private var loadError: String?

    @State private var pendingCashes: [Cash] = []
    @State private var recoverError: String?

    @State private var unreadMail = 0
    @State private var unreadChat: [ImType: Int] = [:]
    /// Invitations and agreements waiting on an answer, per chat flavour.
    @State private var awaitingChat: [ImType: Int] = [:]
    /// Group threads where somebody `@`ed us in a message not yet read.
    @State private var mentions: [UnreadMention] = []
    /// Announcements not yet confirmed, by group, oldest group first.
    @State private var announcements: [[GroupAnnouncement]] = []

    /// The DOCK whose top-up sheet is open.
    @State private var toppingUp: DockRegistry.Unpaid?

    @State private var recentGroups: [TxGroup] = []
    @State private var latestNews: [News] = []

    /// How many rows each feed section shows. Enough to be a glance,
    /// few enough that the pane stays a summary rather than becoming a
    /// second copy of the pane it links to.
    private static let feedRows = 5

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            PaneHeader(session: session)
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    GettingStartedCard(session: session)
                    attentionCard
                    if !pendingCashes.isEmpty {
                        pendingCard
                    }
                    recentActivityCard
                    newsCard
                }
                .padding(.bottom, 8)
            }
        }
        .padding()
        .frame(minWidth: 480)
        .onAppear {
            reloadLocal()
            // Re-sync the cash index every time the user lands here, so
            // a Send that has since confirmed drops off the pending list
            // rather than sitting there looking stuck — and top up the
            // two feeds while we are at it.
            Task { await refresh() }
        }
        // A background collect that filed a message changes the unread
        // counts under us. They come from local stores, so re-reading is
        // cheap enough to do on every revision.
        .onChange(of: appState.inboxRevision) { _, _ in
            reloadUnread()
        }
        .sheet(item: $toppingUp) { unpaid in
            DockTopUpSheet(session: session, unpaid: unpaid, onClose: { toppingUp = nil })
        }
    }

    private var pendingCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Image(systemName: "clock.badge.exclamationmark")
                Text("Pending").font(.headline)
                Text("\(pendingCashes.count)")
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                Spacer()
                Button {
                    Task { await refresh() }
                } label: {
                    if loading {
                        ProgressView().controlSize(.small)
                    } else {
                        Label("Refresh", systemImage: "arrow.clockwise")
                    }
                }
                .disabled(loading)
            }
            Text("Cashes affected by a Send that hasn't been confirmed by the chain. The next Refresh after the tx confirms will reconcile them; if the tx never confirms, use Recover on a spent input to put it back in play.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            ForEach(pendingCashes, id: \.compositeKey) { cash in
                pendingRow(cash)
                    .padding(.vertical, 4)
            }

            if let err = loadError {
                CopyableText(err, font: .caption, color: .red)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let err = recoverError {
                CopyableText(err, font: .caption)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(20)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color(NSColor.controlBackgroundColor))
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    @ViewBuilder
    private func pendingRow(_ cash: Cash) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    if cash.pendingSpend {
                        Label("Spending", systemImage: "arrow.up.forward")
                            .font(.caption.bold())
                            .foregroundStyle(.orange)
                    } else {
                        Label("Awaiting confirmation", systemImage: "arrow.down.circle")
                            .font(.caption.bold())
                            .foregroundStyle(.blue)
                    }
                    Text(formatBch(cash.value))
                        .font(.callout.monospacedDigit())
                }
                if let cashId = cash.cashId {
                    CopyableText(
                        display: cashId.elidingMiddle(),
                        copy: cashId,
                        font: .caption.monospaced()
                    )
                    .foregroundStyle(.secondary)
                }
            }
            Spacer()
            if cash.pendingSpend, let id = cash.cashId {
                Button("Recover") {
                    recover(cashId: id)
                }
                .buttonStyle(.bordered)
                .controlSize(.regular)
                .help("Un-mark this cash as spent. The cash becomes spendable again — use only if the broadcast tx is definitely not going to confirm.")
            }
        }
    }

    // MARK: - attention

    /// Android puts these as badges on the home grid's icons. A Mac
    /// window has a sidebar doing the navigating, so they become a row
    /// of tiles here — same counts, same click-through, one screen.
    private var attentionCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Needs attention").font(.headline)

            if attentionTiles.isEmpty {
                HStack(spacing: 8) {
                    Image(systemName: "checkmark.circle")
                        .foregroundStyle(.green)
                    Text("Nothing unread. You are all caught up.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
            } else {
                // Wraps instead of scrolling: five tiles at a narrow
                // window width would otherwise hide the last two behind
                // a scroll gesture nobody knows is there.
                LazyVGrid(
                    columns: [GridItem(.adaptive(minimum: 150), spacing: 10)],
                    alignment: .leading,
                    spacing: 10
                ) {
                    ForEach(attentionTiles) { tile in
                        attentionTile(tile)
                    }
                }
            }
        }
        .padding(20)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color(NSColor.controlBackgroundColor))
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    /// One unread surface worth showing. Built rather than hard-coded so
    /// the zero-hiding rule lives in exactly one place.
    private struct AttentionTile: Identifiable {
        let id: String
        let title: String
        let count: Int
        let systemImage: String
        let tint: Color
        /// Set for a chat flavour's tile: draws that flavour's own icon
        /// (``ChatModeIcon``) in place of `systemImage`.
        var chatMode: ImType? = nil
        let open: () -> Void
        /// Whether this counts things waiting on an answer rather than
        /// things unread. The two clear differently, and saying "unread"
        /// of an invitation promises that opening it is enough.
        var awaitingAnswer: Bool = false
        /// Hover text, when the generic unread/awaiting wording would
        /// say the wrong thing.
        var help: String? = nil
    }

    /// `fapi.cid.cash` out of `fudp://fapi.cid.cash:8500` — enough to
    /// tell two servers apart on a tile without the scheme and port.
    private static func host(of url: String) -> String {
        URLComponents(string: url)?.host ?? url
    }

    private var attentionTiles: [AttentionTile] {
        var tiles: [AttentionTile] = []
        // First, because it is the one thing here that stops the rest
        // from arriving: a DOCK out of balance holds every message
        // addressed to the mailboxes it serves. Counted in mailboxes,
        // since the server will not say how many messages it holds.
        //
        // A paid top-up keeps its tile, turned blue, until the server
        // actually serves again: dismissing it at Pay would read as
        // "fixed" before anything was credited, and an orange "Top up"
        // still showing would invite paying twice.
        for unpaid in appState.unpaidDocks {
            let host = Self.host(of: unpaid.dockUrl)
            let title: String, symbol: String, tint: Color, help: String
            switch unpaid.stage() {
            case .needsPayment:
                title = String(localized: "Top up \(host)")
                symbol = "creditcard.trianglebadge.exclamationmark"
                tint = .orange
                help = String(localized: "\(unpaid.dockUrl) stopped handing over messages: \(unpaid.message). Click to top up your balance there.")
            case .confirming:
                title = String(localized: "Top-up confirming: \(host)")
                symbol = "hourglass"
                tint = .blue
                help = String(localized: "Paid. Messages from \(unpaid.dockUrl) resume once a block confirms the payment and the server credits it. Click for the txid.")
            case .lapsed:
                title = String(localized: "Top-up not credited: \(host)")
                symbol = "exclamationmark.arrow.circlepath"
                tint = .orange
                help = String(localized: "A top-up to \(unpaid.dockUrl) was sent over half an hour ago and the server still refuses. Click to check the txid or pay again.")
            }
            tiles.append(AttentionTile(
                id: "dock.unpaid.\(unpaid.dockUrl)",
                title: title,
                count: max(unpaid.recipientIds.count, 1),
                systemImage: symbol, tint: tint,
                open: { toppingUp = unpaid },
                awaitingAnswer: true,
                help: help
            ))
        }
        if unreadMail > 0 {
            tiles.append(AttentionTile(
                id: "mail", title: String(localized: "Cmail"), count: unreadMail,
                systemImage: "envelope.fill", tint: .accentColor,
                open: { appState.selectedPane = .mail }
            ))
        }
        // Somebody is asking for their first FCH, and this identity
        // asked to be told. Off by default, so this tile only appears
        // for a helper who opted in — see ``FirstFchBoardView``.
        if appState.newcomersWaiting > 0 {
            tiles.append(AttentionTile(
                id: "firstFch", title: String(localized: "Help beginners"), count: appState.newcomersWaiting,
                systemImage: "hand.raised.fill", tint: .teal,
                open: { appState.openFirstFchBoard() }
            ))
        }
        // Announcements waiting to be read and confirmed, one per group.
        // The thread opens with them pinned above its messages.
        for group in announcements {
            let conversation = group[0].conversation
            let name = ChatFormat.title(of: conversation)
            tiles.append(AttentionTile(
                id: "announcement.\(conversation.id)",
                title: String(localized: "Announcement in \(name)"),
                count: group.count,
                systemImage: "megaphone.fill", tint: ChatModeStyle.of(conversation.type).tint,
                open: { appState.openChat(conversation: conversation) },
                help: String(localized: "Open \(name) to read and confirm \(String(group.count)) announcement(s)")
            ))
        }
        // Somebody waiting on you in a group, first of the chat tiles:
        // the most direct question there is. One per group, opening it.
        for mention in mentions {
            tiles.append(AttentionTile(
                id: "mention.\(mention.id)",
                title: String(localized: "Mentioned you in \(mention.groupName)"),
                count: mention.count,
                systemImage: "at", tint: .red,
                open: { appState.openChat(conversation: mention.conversation) },
                help: String(localized: "Open \(mention.groupName) — \(String(mention.count)) messages that mention you")
            ))
        }
        // Chat flavours keep the colour, word and icon they have
        // everywhere else — ChatModeStyle is the single table those come
        // from, and a square being red here and red there is the whole
        // point of it.
        for style in ChatModeStyle.all {
            let count = unreadChat[style.mode] ?? 0
            guard count > 0 else { continue }
            tiles.append(AttentionTile(
                id: style.id, title: WalletPane(chatMode: style.mode).title, count: count,
                systemImage: style.systemImage, tint: style.tint,
                chatMode: style.mode,
                open: { appState.openChat(mode: style.mode) }
            ))
        }
        // Invitations are not messages and never raise an unread count,
        // so without their own tile one that arrives in the background
        // is visible only from inside its tab — where Android would have
        // put a dialog in front of the user.
        for style in ChatModeStyle.all {
            let count = awaitingChat[style.mode] ?? 0
            guard count > 0 else { continue }
            tiles.append(AttentionTile(
                id: "\(style.id).awaiting",
                title: style.mode == .room ? String(localized: "Room invitations") : String(localized: "\(style.title): answers due"),
                count: count,
                systemImage: "envelope.badge", tint: .orange,
                // A team's count is cleared by answering, not by looking,
                // so it opens the sheet where the answering happens
                // rather than the list it is counted over.
                open: {
                    if style.mode == .team { appState.openTeamOffers() }
                    else { appState.openChat(mode: style.mode) }
                },
                // Not unread — see ``attentionTile``.
                awaitingAnswer: true
            ))
        }
        return tiles
    }

    private func attentionTile(_ tile: AttentionTile) -> some View {
        Button(action: tile.open) {
            HStack(spacing: 10) {
                Group {
                    if let mode = tile.chatMode {
                        ChatModeIcon(mode: mode)
                    } else {
                        Image(systemName: tile.systemImage)
                    }
                }
                    .font(.title3)
                    .foregroundStyle(tile.tint)
                    .frame(width: 24)
                VStack(alignment: .leading, spacing: 1) {
                    Text("\(tile.count)")
                        .font(.title3.bold())
                        .monospacedDigit()
                    Text(tile.title)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer(minLength: 0)
            }
            .padding(.vertical, 8)
            .padding(.horizontal, 12)
            .background(tile.tint.opacity(0.10))
            .clipShape(RoundedRectangle(cornerRadius: 8))
        }
        .buttonStyle(.plain)
        .contentShape(Rectangle())
        // An invitation is not an unread message: reading it changes
        // nothing, and the count stands until it is answered. Calling it
        // unread is what made a tile that would not clear look broken.
        .help(tile.help ?? (tile.awaitingAnswer
              ? String(localized: "Open \(tile.title) — \(String(tile.count)) waiting on your answer, and counted until you give one")
              : String(localized: "Open \(tile.title) — \(String(tile.count)) unread")))
    }

    // MARK: - recent activity

    private var recentActivityCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            sectionHeader(
                String(localized: "Recent activity"),
                systemImage: "arrow.left.arrow.right",
                open: .transactions
            )

            if recentGroups.isEmpty {
                emptyNote(String(localized: "No transactions yet for this FID."))
            } else {
                ForEach(recentGroups.prefix(Self.feedRows), id: \.txid) { group in
                    activityRow(group)
                }
            }
        }
        .padding(20)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color(NSColor.controlBackgroundColor))
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    private func activityRow(_ group: TxGroup) -> some View {
        HStack(spacing: 10) {
            Image(systemName: group.netSats >= 0 ? "arrow.down.circle.fill" : "arrow.up.forward.circle.fill")
                .foregroundStyle(group.netSats >= 0 ? Color.green : Color.orange)

            Text(signedBch(group.netSats))
                .font(.callout.monospacedDigit())

            CopyableText.elidingMiddle(
                group.txid, head: 6, tail: 6,
                font: .caption.monospaced(),
                color: .secondary
            )

            Spacer(minLength: 8)

            if let t = group.time {
                Text(Date(timeIntervalSince1970: TimeInterval(t))
                        .formatted(.relative(presentation: .named)))
                    .font(.caption)
                    .foregroundStyle(.tertiary)
            } else {
                Text("unconfirmed")
                    .font(.caption)
                    .foregroundStyle(.tertiary)
            }
        }
    }

    // MARK: - news

    private var newsCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            sectionHeader(String(localized: "Latest news"), systemImage: "dot.radiowaves.left.and.right", open: .news)

            if latestNews.isEmpty {
                emptyNote(String(localized: "The chain-wide feed hasn't loaded yet."))
            } else {
                ForEach(Array(latestNews.prefix(Self.feedRows).enumerated()), id: \.offset) { _, item in
                    newsRow(item)
                }
            }
        }
        .padding(20)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color(NSColor.controlBackgroundColor))
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    private func newsRow(_ item: News) -> some View {
        HStack(spacing: 10) {
            Button { inspectFid(item.doer ?? "") } label: {
                FidAvatarView(fid: item.doer ?? "", size: 24)
            }
            .buttonStyle(.plain)
            .disabled((item.doer ?? "").isEmpty)
            .help("Show this FID's details, standing and ratings")

            if let act = item.act, !act.isEmpty {
                Text(act)
                    .font(.caption2.bold())
                    .padding(.horizontal, 5).padding(.vertical, 1)
                    .background(Color.orange.opacity(0.15))
                    .clipShape(RoundedRectangle(cornerRadius: 4))
            }

            if let type = FeipProtocol.displayName(forSn: item.objectType) {
                Text(type)
                    .font(.caption2.bold())
                    .padding(.horizontal, 5).padding(.vertical, 1)
                    .background(Color.blue.opacity(0.15))
                    .clipShape(RoundedRectangle(cornerRadius: 4))
            }

            Text(item.objectName
                 ?? item.objectId?.elidingMiddle(head: 6, tail: 6)
                 ?? "—")
                .font(.callout)
                .lineLimit(1)
                .truncationMode(.middle)

            Spacer(minLength: 8)

            if let t = item.time {
                Text(Date(timeIntervalSince1970: TimeInterval(t))
                        .formatted(.relative(presentation: .named)))
                    .font(.caption)
                    .foregroundStyle(.tertiary)
            }
        }
    }

    // MARK: - section chrome

    private func sectionHeader(
        _ title: String,
        systemImage: String,
        open pane: WalletPane
    ) -> some View {
        HStack(spacing: 8) {
            Image(systemName: systemImage)
            Text(title).font(.headline)
            Spacer()
            Button("See all") { appState.selectedPane = pane }
                .buttonStyle(.link)
                .font(.caption)
        }
    }

    private func emptyNote(_ text: String) -> some View {
        Text(text)
            .font(.caption)
            .foregroundStyle(.secondary)
    }

    // MARK: - actions

    /// Everything that can be answered from disk. Runs before any
    /// network call so the pane is never blank while the server thinks.
    private func reloadLocal() {
        reloadPending()
        reloadUnread()
        reloadRecentActivity()
        reloadNews()
    }

    private func reloadUnread() {
        unreadMail = (try? session.mails.unreadCount()) ?? 0
        var byType: [ImType: Int] = [:]
        for style in ChatModeStyle.all {
            byType[style.mode] = (try? session.conversations.unread(type: style.mode)) ?? 0
        }
        unreadChat = byType
        var awaiting: [ImType: Int] = [:]
        for style in ChatModeStyle.all {
            awaiting[style.mode] = session.awaitingAnswer(type: style.mode)
        }
        awaitingChat = awaiting
        // Our CID, so an `@` of it counts here before Chat is opened.
        appState.chatNames.resolve([session.liveFid], session: session)
        mentions = session.unreadMentions(myCid: appState.chatNames.cid(of: session.liveFid))
        announcements = Dictionary(grouping: session.unconfirmedAnnouncements(), by: \.conversation.id)
            .values
            .sorted { ($0.first?.message.timestamp ?? 0) < ($1.first?.message.timestamp ?? 0) }
    }

    private func reloadRecentActivity() {
        let cashes = (try? session.wallet.cachedRecentActivity(forFid: session.liveFid))?.cashes ?? []
        recentGroups = TxGroup.group(cashes)
    }

    private func reloadNews() {
        latestNews = (try? session.newsCache.load())?.news ?? []
    }

    @MainActor
    private func refresh() async {
        loading = true
        loadError = nil
        defer { loading = false }

        // The cash sync is the one that can fail loudly: it is what the
        // pending list is built from, and a stale pending row is a user
        // wondering whether their money moved.
        do {
            _ = try await session.wallet.refreshCashes(forFid: session.liveFid)
            reloadPending()
        } catch {
            self.loadError = String(describing: error)
        }
        // Cashes and the FID record are separate indexes. Coins that just
        // arrived show in the first; the getting-started checklist and the
        // bar's balance read the second, and would otherwise keep the
        // record fetched at connect.
        await appState.refreshLiveFidInfo()

        // The attention tiles count invitations and outstanding
        // agreements from local caches of chain state. Nothing else on
        // this pane refreshes them, so without this the tile can go on
        // advertising an invitation that was answered or withdrawn long
        // ago — through every relaunch, since a relaunch re-reads the
        // same rows. Throttled in the session, so landing here
        // repeatedly costs one query a minute.
        await session.refreshTeamAnswers()
        reloadUnread()

        // The two feeds are a glance, not a source of truth. A server
        // that cannot answer them should leave the last known rows on
        // screen rather than replace this pane with an error.

        // Deliberately the *default* page size, matching Transactions:
        // this call writes the shared `.all` cold-start blob, and asking
        // for a shorter page here would quietly shrink what Transactions
        // paints on its next cold open.
        if let page = try? await session.wallet.fetchRecentActivity(
            forFid: session.liveFid
        ) {
            recentGroups = TxGroup.group(page.cashes)
        }

        // Rendered, not cached. `NewsStore.save` replaces the whole
        // window, so writing this five-row page would truncate the two
        // hundred rows the News pane keeps for its own cold start. That
        // pane owns the cache; this one is only ever borrowing a glance
        // at the top of it.
        if let page = try? await session.newsService.fetch(.newest, size: Self.feedRows) {
            latestNews = page.news
        }
    }

    private func reloadPending() {
        do {
            let snap = try session.cashes.snapshot(forAddress: session.liveFid)
            // Show anything in a non-confirmed local state. The
            // .unknown rows are change cashes the wallet just minted;
            // pendingSpend rows are inputs the wallet just spent.
            pendingCashes = (snap?.cashes ?? []).filter {
                $0.pendingSpend || $0.localState != .onchain
            }
        } catch {
            pendingCashes = []
        }
    }

    private func recover(cashId: String) {
        recoverError = nil
        do {
            _ = try session.wallet.recoverPendingSpend(
                cashId: cashId, forFid: session.liveFid
            )
            reloadPending()
        } catch {
            recoverError = String(describing: error)
        }
    }

    // MARK: - format

    /// Signed so the direction of a transaction is readable without
    /// decoding the arrow glyph beside it.
    private func signedBch(_ sats: Int64) -> String {
        (sats >= 0 ? "+" : "−") + formatBch(abs(sats))
    }

    private func formatBch(_ sats: Int64) -> String {
        let bch = Double(sats) / Double(Cash.satoshisPerBch)
        let formatter = NumberFormatter()
        formatter.minimumFractionDigits = 0
        formatter.maximumFractionDigits = 8
        formatter.usesGroupingSeparator = true
        return (formatter.string(from: NSNumber(value: bch)) ?? "0") + " FCH"
    }
}

private extension Cash {
    /// Stable key for SwiftUI list iteration: the cash id.
    var compositeKey: String {
        cashId ?? "\(birthTxId):\(birthIndex)"
    }
}
