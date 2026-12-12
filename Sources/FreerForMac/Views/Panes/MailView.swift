import SwiftUI
import FCCore
import FCDomain
import FCUI

/// On-chain mail — the Mac port of Android's `MailActivity` /
/// `ReadMailActivity` / `DeleteMailActivity` / `MailDeletedActivity`.
///
/// Three tabs over one store: Inbox (what others sent us), Sent (what we
/// sent), Deleted (mail whose newest carve is a delete — kept, because
/// the chain can recover it).
///
/// **Bodies are sealed at rest**, so the pane decrypts as it goes: only
/// the rows it is about to draw, and only once per pane life. That is
/// why the list is paginated rather than rendering the whole mailbox —
/// each row costs an ECDH the first time it appears.
///
/// **The envelope is public.** Sender, recipient, time and the notice
/// fee are ordinary indexed fields on the chain; only the body is
/// encrypted. The pane says so out loud rather than letting the padlocks
/// imply more privacy than there is.
struct MailView: View {
    @Environment(AppState.self) private var appState
    @Environment(\.inspectFid) private var inspectFid
    let session: ActiveSession

    private enum Tab: String, CaseIterable, Identifiable {
        case inbox = "Inbox"
        case sent = "Sent"
        case deleted = "Deleted"
        var id: String { rawValue }
    }

    @State private var tab: Tab = .inbox
    @State private var rows: [Mail] = []
    @State private var sortKey: MailSort?
    @State private var ascending = false
    @State private var loadError: String?
    @State private var search = ""
    @State private var visibleLimit = 50

    @State private var syncing = false
    @State private var syncError: String?
    @State private var syncSummary: String?
    @State private var didAutoSync = false

    /// Non-nil while the compose sheet is up. Presented with
    /// `.sheet(item:)` so the sheet is built from the preset it was
    /// opened with — `isPresented:` plus a separate preset state could
    /// build it from a stale (nil) preset and lose the reply's To and
    /// quote.
    @State private var compose: ComposeRequest?
    /// A reply asked for from the read sheet, opened once that sheet has
    /// finished dismissing — macOS drops a sheet presented in the same
    /// update that dismisses another.
    @State private var pendingReply: MailComposeSheet.Preset?
    @State private var readingMail: Mail?
    @State private var pendingDelete: Mail?
    @State private var carving = false
    @State private var carveTxid: String?
    /// Whether this view is on screen: a carve approved after the user
    /// left reports in the window's notices instead.
    @State private var presence = PanePresence()

    /// mail id → decrypted body, in memory only, for this pane's life.
    /// Never written back to the store — see ``MailsStore``.
    @State private var bodies: [String: String] = [:]

    // MARK: - derived

    private var tabRows: [Mail] {
        let me = session.liveFid
        switch tab {
        case .inbox:   return rows.filter { !$0.isDeleted && $0.isIncoming(for: me) }
        case .sent:    return rows.filter { !$0.isDeleted && !$0.isIncoming(for: me) }
        case .deleted: return rows.filter(\.isDeleted)
        }
    }

    /// Search runs over rows *with their decrypted bodies attached*, so
    /// a query matches text the reader can actually see. A sealed body
    /// contributes nothing — see `Mail.matches(query:)`.
    private var filtered: [Mail] {
        let needle = search.trimmingCharacters(in: .whitespaces)
        let found = needle.isEmpty ? tabRows : tabRows.filter { withBody($0).matches(query: needle) }
        guard let key = sortKey else { return found }
        return LocalSort.sorted(found, ascending: ascending, by: key.value)
    }

    private var visible: [Mail] { Array(filtered.prefix(visibleLimit)) }

    private var unreadCount: Int {
        rows.filter { $0.unread == true && !$0.isDeleted }.count
    }

    private func withBody(_ mail: Mail) -> Mail {
        guard let id = mail.id, let body = bodies[id] else { return mail }
        var m = mail
        m.content = body
        return m
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            PaneHeader(session: session)
            TabPanel {
                tabRow
            } controls: {
                toolbar
            } content: {
                banner

                if let err = loadError {
                    card {
                        CopyableLabel(String(localized: "Couldn't load Cmail"), systemImage: "exclamationmark.triangle")
                            .foregroundStyle(.red)
                        CopyableText(err, font: .callout).foregroundStyle(.red)
                    }
                } else {
                    list
                }

                Spacer(minLength: 0)
            }
        }
        .padding()
        .frame(minWidth: 560)
        .tracksPresence(presence)
        .onAppear {
            reload()
            if !didAutoSync {
                didAutoSync = true
                Task { await syncFromChain() }
            }
        }
        .onChange(of: tab) { _, _ in visibleLimit = 50 }
        .onChange(of: search) { _, _ in visibleLimit = 50 }
        .sheet(item: $compose) { request in
            MailComposeSheet(
                session: session,
                preset: request.preset,
                onSent: { txid in
                    compose = nil
                    syncError = nil
                    carveTxid = txid
                    tab = .sent
                    reload()
                },
                onCancel: {
                    compose = nil
                }
            )
        }
        .sheet(item: $readingMail, onDismiss: {
            if let preset = pendingReply {
                pendingReply = nil
                compose = ComposeRequest(preset: preset)
            }
        }) { mail in
            MailReadSheet(
                session: session,
                mail: withBody(mail),
                onClose: { readingMail = nil; reload() },
                onReply: { original in
                    pendingReply = replyPreset(to: original)
                    readingMail = nil
                },
                onDelete: { original in
                    readingMail = nil
                    pendingDelete = original
                }
            )
        }
        .alert(
            pendingDelete?.isDeleted == true ? "Recover this Cmail?" : "Delete this Cmail?",
            isPresented: Binding(
                get: { pendingDelete != nil },
                set: { if !$0 { pendingDelete = nil } }
            )
        ) {
            Button("Cancel", role: .cancel) { pendingDelete = nil }
            if let mail = pendingDelete, mail.isDeleted {
                Button("Recover on-chain") {
                    pendingDelete = nil
                    Task { await setDeleted(mail, deleted: false) }
                }
                .disabled(!session.canSign)
            } else if let mail = pendingDelete {
                Button("Delete on-chain", role: .destructive) {
                    pendingDelete = nil
                    Task { await setDeleted(mail, deleted: true) }
                }
                .disabled(!session.canSign)
            }
            Button("Remove from this device", role: .destructive) {
                if let mail = pendingDelete { removeLocally(mail) }
                pendingDelete = nil
            }
        } message: {
            if pendingDelete?.isDeleted == true {
                Text("Carves a recover record so this Cmail comes back on every device (small miner fee). Removing it from this device instead just hides it here — the next chain sync brings it back.")
            } else {
                Text("Carves a delete record so the Cmail is marked deleted on every device (small miner fee). It stays recoverable. Removing it from this device instead only hides it here — the next chain sync brings it back, because the Cmail still exists on the chain.")
            }
        }
    }

    // MARK: - chrome

    /// The tabs, on top of the panel; the selected one joins it.
    private var tabRow: some View {
        PanelTabs(selection: $tab, values: Tab.allCases) { t in
            t == .inbox && unreadCount > 0 ? Text("Inbox (\(unreadCount))") : Text(t.rawValue)
        }
    }

    private var toolbar: some View {
        HStack(spacing: 12) {
            SearchField(String(localized: "Search sender, body, id…"), text: $search, minWidth: 140)
                .help("Matches the correspondents, their names, the id, and the body of any Cmail that has been decrypted")

            SortMenu(field: $sortKey, ascending: $ascending, fields: MailSort.allCases,
                         label: { $0.label }, defaultLabel: String(localized: "Default"),
                         orderApplies: sortKey != nil)

            if unreadCount > 0 {
                Button("Mark all read") { markAllRead() }
                    .help("Clears the unread count without opening each Cmail")
            }

            Button {
                Task { await syncFromChain() }
            } label: {
                if syncing {
                    ProgressView().controlSize(.small)
                } else {
                    Label("Refresh", systemImage: "arrow.clockwise")
                }
            }
            .disabled(syncing)
            .help("Pull Cmail sent to or from this FID")

            Button {
                compose = ComposeRequest(preset: nil)
            } label: {
                Label("Write", systemImage: "plus")
            }
            .buttonStyle(.borderedProminent)
            .disabled(!session.canSign)
            .help(session.canSign
                  ? "Write a new Cmail"
                  : "Watch-only identity — no key to sign or encrypt a Cmail with")
        }
    }

    @ViewBuilder
    private var banner: some View {
        if let err = syncError {
            HStack(spacing: 6) {
                Image(systemName: "exclamationmark.triangle").foregroundStyle(.orange)
                CopyableText(String(localized: "Chain sync failed: \(err)"), font: .caption)
                    .foregroundStyle(.orange)
            }
        } else if let txid = carveTxid {
            HStack(spacing: 6) {
                Image(systemName: "checkmark.seal").foregroundStyle(.green)
                CopyableText(
                    display: String(localized: "Broadcast — tx \(txid.elidingMiddle(head: 8, tail: 8)). It settles once a block confirms it."),
                    copy: txid,
                    font: .caption
                )
                .foregroundStyle(.green)
            }
        } else if let summary = syncSummary {
            CopyableText(summary, font: .caption).foregroundStyle(.secondary)
        }
    }

    // MARK: - list

    @ViewBuilder
    private var list: some View {
        if tabRows.isEmpty {
            emptyCard
        } else if visible.isEmpty {
            card {
                Label("No matches", systemImage: "magnifyingglass")
                    .foregroundStyle(.secondary)
                Text("Nothing in \(tab.rawValue) matches “\(search)”. Bodies are searchable once they have been decrypted; a Cmail sealed to a key you don't have here can only be found by its correspondent or id.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        } else {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 0) {
                    ForEach(visible) { mail in
                        row(mail)
                            .padding(.vertical, 10)
                            .padding(.horizontal, 16)
                        Divider()
                    }
                    if filtered.count > visible.count {
                        Button {
                            visibleLimit += 50
                            decryptVisible()
                        } label: {
                            Label(
                                "Load \(min(50, filtered.count - visible.count)) more of \(filtered.count)",
                                systemImage: "chevron.down"
                            )
                            .font(.callout)
                        }
                        .buttonStyle(.borderless)
                        .padding(12)
                    }
                }
                .background(Color(NSColor.controlBackgroundColor))
                .clipShape(RoundedRectangle(cornerRadius: 12))
            }
        }
    }

    private var emptyCard: some View {
        card {
            switch tab {
            case .inbox:
                Label("No Cmail", systemImage: "tray")
                    .foregroundStyle(.secondary)
                Text("Cmail sent to this FID lands here. Each one is a transaction that pays you a small notice fee — which is why the sender, the recipient and the time are public, and only the body is encrypted.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            case .sent:
                Label("Nothing sent yet", systemImage: "paperplane")
                    .foregroundStyle(.secondary)
                Text("Cmail you send is readable by you afterwards — it is encrypted to both keys, not just the recipient's.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            case .deleted:
                Label("Nothing deleted", systemImage: "trash")
                    .foregroundStyle(.secondary)
                Text("Deleted Cmail is kept here rather than thrown away, because a delete is a chain record you can undo.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    @ViewBuilder
    private func row(_ mail: Mail) -> some View {
        let me = session.liveFid
        let other = mail.counterparty(for: me) ?? "?"

        HStack(alignment: .top, spacing: 12) {
            ZStack(alignment: .topLeading) {
                Button { inspectFid(other) } label: {
                    FidAvatarView(fid: other, size: 40)
                }
                .buttonStyle(.plain)
                .help("Show this FID's details, standing and ratings")
                if mail.unread == true {
                    Circle()
                        .fill(Color.accentColor)
                        .frame(width: 9, height: 9)
                        .offset(x: -3, y: -1)
                }
            }

            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Text(mail.counterpartyName(for: me).map(displayName) ?? "?")
                        .font(mail.unread == true ? .body.bold() : .body)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    if let party = mail.counterparty(for: me) {
                        ContactLabelText(fid: party, font: .callout)
                    }

                    if mail.lastHeight == MailsStore.unconfirmedHeight {
                        chip(String(localized: "Pending"), color: .orange)
                    }
                    if mail.isDeleted {
                        chip(String(localized: "Deleted"), color: .red)
                    }
                    if let fee = mail.noticeFee, fee > 0 {
                        chip(
                            "\(mail.isIncoming(for: me) ? "+" : "−")\(NoticeFee.coinString(satoshis: fee)) F",
                            color: mail.isIncoming(for: me) ? .green : .secondary
                        )
                    }

                    Spacer(minLength: 8)

                    if let t = mail.birthTime {
                        Text(Self.dateFormatter.string(from: Date(timeIntervalSince1970: TimeInterval(t))))
                            .font(.caption)
                            .foregroundStyle(.tertiary)
                    }
                }

                preview(mail)
            }

            HStack(spacing: 4) {
                if !mail.isDeleted {
                    Button {
                        compose = ComposeRequest(preset: replyPreset(to: mail))
                    } label: {
                        Image(systemName: "arrowshape.turn.up.left")
                    }
                    .buttonStyle(.borderless)
                    .disabled(!session.canSign)
                    .help("Reply")
                }

                Button(role: mail.isDeleted ? nil : .destructive) {
                    pendingDelete = mail
                } label: {
                    Image(systemName: mail.isDeleted ? "arrow.uturn.backward" : "trash")
                }
                .buttonStyle(.borderless)
                .help(mail.isDeleted ? "Recover or remove" : "Delete")
            }
            .foregroundStyle(.secondary)
        }
        .contentShape(Rectangle())
        .onTapGesture { open(mail) }
        .contextMenu {
            Button("Open") { open(mail) }
            Button("Show \(mail.isIncoming(for: me) ? "sender" : "recipient")'s FID details") {
                inspectFid(other)
            }
        }
    }

    @ViewBuilder
    private func preview(_ mail: Mail) -> some View {
        if let id = mail.id, let body = bodies[id] {
            Text(body)
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(2)
        } else if mail.decrypted == false {
            HStack(spacing: 4) {
                Image(systemName: "lock.slash")
                Text(session.canSign
                     ? "Sealed to a key this identity doesn't hold"
                     : "Watch-only identity — no key to open this")
            }
            .font(.caption)
            .foregroundStyle(.tertiary)
        } else {
            Text(mail.id.map { "id \($0.elidingMiddle(head: 8, tail: 8))" } ?? "")
                .font(.caption)
                .foregroundStyle(.tertiary)
        }
    }

    private func displayName(_ raw: String) -> String {
        (try? FchAddress(fid: raw)) != nil ? raw.elidingMiddle(head: 8, tail: 8) : raw
    }

    private func chip(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.caption2.bold())
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(Capsule().fill(color.opacity(0.15)))
            .foregroundStyle(color)
    }

    private func card(@ViewBuilder _ content: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 8, content: content)
            .padding(20)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color(NSColor.controlBackgroundColor))
            .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    private static let dateFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateStyle = .medium
        f.timeStyle = .short
        return f
    }()

    // MARK: - actions

    private func reload() {
        do {
            rows = try session.mails.all()
            loadError = nil
            decryptVisible()
        } catch {
            loadError = String(describing: error)
        }
    }

    /// Decrypt the bodies of the rows about to be drawn, once each.
    /// Sealed rows we already failed on are not retried — the key hasn't
    /// changed since a moment ago.
    private func decryptVisible() {
        guard session.canSign else { return }
        let needed = visible.compactMap(\.id).filter { bodies[$0] == nil }
        guard !needed.isEmpty, let priv = try? session.livePrikey() else { return }
        for mail in visible {
            guard let id = mail.id, bodies[id] == nil, mail.cipher != nil else { continue }
            var copy = mail
            if copy.parseDetail(privkey: priv), let text = copy.content {
                bodies[id] = text
            }
        }
    }

    private func open(_ mail: Mail) {
        readingMail = mail
        guard let id = mail.id, mail.unread == true else { return }
        _ = try? session.mails.markRead(id: id)
        // Reflect it immediately; `reload()` on sheet close re-reads.
        if let index = rows.firstIndex(where: { $0.id == id }) {
            rows[index].unread = false
        }
    }

    private func markAllRead() {
        do {
            _ = try session.mails.markAllRead()
            reload()
        } catch {
            loadError = String(describing: error)
        }
    }

    /// Same pattern as Android's reply head, in local time.
    private static let replyTimeFormat: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd HH:mm"
        return f
    }()

    /// Android's `MailActivity.makeReplyHead`: `Re: <first 48 chars>`,
    /// the time the mail being answered was sent, and its id, then a
    /// rule. Kept identical so a reply written here reads the same in
    /// the Android client — mail has no threading, and this quoted head
    /// is all a reader gets. It costs bytes from a tight budget, which
    /// the compose counter shows immediately. A line whose value we
    /// don't have (an undecrypted body, a missing time) is left out.
    private func replyPreset(to mail: Mail) -> MailComposeSheet.Preset {
        var lines: [String] = []
        if let body = mail.id.flatMap({ bodies[$0] }) ?? mail.content, !body.isEmpty {
            lines.append("Re: " + (body.count > 48 ? String(body.prefix(48)) + "..." : body))
        }
        if let t = mail.birthTime {
            lines.append("Time:" + Self.replyTimeFormat.string(from: Date(timeIntervalSince1970: TimeInterval(t))))
        }
        if let id = mail.id { lines.append("ID:" + id) }
        let head = lines.isEmpty ? "" : lines.joined(separator: "\n") + "\n----\n"
        return MailComposeSheet.Preset(
            recipient: mail.counterparty(for: session.liveFid) ?? "",
            body: head,
            replyingTo: mail
        )
    }

    private func syncFromChain() async {
        guard !syncing else { return }
        syncing = true
        syncError = nil
        defer { syncing = false }
        do {
            let priv = try? session.livePrikey()
            let result = try await session.mailService.syncOnChainMails(
                fid: session.liveFid,
                privkey: priv,
                into: session.mails,
                contacts: session.contacts
            )
            carveTxid = nil
            if result.total == 0 {
                syncSummary = String(localized: "No new Cmail on-chain.")
            } else {
                var parts = ["\(result.merged) Cmail\(result.merged == 1 ? "" : "s") synced"]
                if result.newUnread > 0 { parts.append("\(result.newUnread) new") }
                if result.deleted > 0 { parts.append("\(result.deleted) deleted") }
                if result.undecryptable > 0 {
                    parts.append(String(localized: "\(String(result.undecryptable)) could not be decrypted"))
                    parts.append(contentsOf: result.failureReasons)
                }
                syncSummary = parts.joined(separator: " · ")
            }
            reload()
        } catch {
            syncError = String(describing: error)
        }
    }

    /// Carve a delete (or recover) and flip the local row immediately so
    /// the mail moves tabs now rather than at the next sync. The chain
    /// confirms it afterwards; if the carve never lands, the next sync
    /// puts the row back where it belongs.
    /// A carve's result: in the pane while this view is on screen, else
    /// in the window's notices. `route` is taken before the carve.
    private func carved(_ route: OutcomeRoute, _ text: String, txid: String) {
        route.deliver(String(localized: "\(text) — tx \(txid.elidingMiddle(head: 8, tail: 8))."), copy: txid) { carveTxid = txid }
    }

    private func carveFailed(_ route: OutcomeRoute, _ error: Error) {
        let message = String(describing: error)
        route.deliver(String(localized: "Couldn't carve: \(message)"), failure: true) { syncError = message }
    }

    private func setDeleted(_ mail: Mail, deleted: Bool) async {
        guard let id = mail.id, session.canSign, !carving else { return }
        let route = appState.outcomeRoute(presence)
        carving = true
        syncError = nil
        carveTxid = nil
        defer { carving = false }
        do {
            let txid = try await session.carveMailDeleteOnChain(
                mailIds: [id], recover: !deleted
            )
            carved(route, deleted ? String(localized: "Cmail delete broadcast") : String(localized: "Cmail restore broadcast"), txid: txid)
            var updated = mail
            updated.active = !deleted
            if deleted { updated.unread = false }
            try session.mails.upsert(updated)
            reload()
        } catch {
            carveFailed(route, error)
        }
    }

    private func removeLocally(_ mail: Mail) {
        guard let id = mail.id else { return }
        do {
            _ = try session.mails.remove(id: id)
            bodies[id] = nil
            reload()
        } catch {
            loadError = String(describing: error)
        }
    }
}

/// One opening of the compose sheet.
private struct ComposeRequest: Identifiable {
    let id = UUID()
    var preset: MailComposeSheet.Preset?
}
