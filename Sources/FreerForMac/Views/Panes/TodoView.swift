import SwiftUI
import FCDomain
import FCUI

/// Everything waiting for this identity's answer, in one list — Android's
/// Todo (`PendingIssueActivity`), and the same page as iOS's `TodoView`.
///
/// ``OverviewView``'s "Needs attention" tiles count these per chat
/// flavour; this lists them one by one, with who and which group.
///
/// The questions themselves are asked where they belong, as banners in
/// the Chat pane: a room invitation on the Room page, a consensus change
/// on the Team page. This page is the index of them, so one that arrived
/// while the user was elsewhere is found without visiting all four. Each
/// row goes to where it is answered: the sheet that answers it, or the
/// chat page whose banner does.
struct TodoView: View {

    let session: ActiveSession
    /// Told the count on every reload, so the sidebar badge drops the
    /// moment a row is answered from a sheet opened here.
    var onCount: (Int) -> Void = { _ in }

    @Environment(AppState.self) private var appState

    @State private var items: [TodoItem] = []
    @State private var showRequests = false
    @State private var showTeamOffers = false
    @State private var showConsensus = false
    @State private var reading: [GroupAnnouncement]?
    @State private var refreshing = false

    private var names: ChatNameBook { appState.chatNames }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            PaneHeader(session: session)
            Divider()

            HStack(spacing: 12) {
                Text("Todo").font(.headline)
                if !items.isEmpty {
                    Text("\(items.count)")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Capsule().fill(Color.secondary.opacity(0.15)))
                }
                Spacer()
                Button { refresh(force: true) } label: {
                    Label("Refresh", systemImage: "arrow.clockwise")
                }
                .disabled(refreshing)
            }
            Text("Invitations, requests and agreements waiting for your answer.")
                .font(.caption)
                .foregroundStyle(.secondary)

            if items.isEmpty {
                Spacer()
                Label("Nothing to do", systemImage: "checkmark.circle")
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity)
                Spacer()
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 8) {
                        ForEach(items) { item in
                            Button { open(item) } label: { row(item) }
                                .buttonStyle(.plain)
                        }
                    }
                }
            }
        }
        .padding()
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .onAppear { refresh() }
        // A background collect filed something: a new invitation or
        // request shows here without leaving and coming back.
        .onChange(of: appState.inboxRevision) { _, _ in reload() }
        .task(id: items.compactMap(\.fid)) {
            names.resolve(items.compactMap(\.fid), session: session)
        }
        .sheet(isPresented: $showRequests, onDismiss: reload) {
            MessageRequestsSheet(
                session: session,
                names: names,
                onClose: { showRequests = false },
                onChanged: reload
            )
        }
        .sheet(isPresented: $showTeamOffers, onDismiss: reload) {
            TeamOffersSheet(
                session: session,
                onClose: { showTeamOffers = false },
                onChanged: reload
            )
        }
        .sheet(isPresented: Binding(get: { reading != nil }, set: { if !$0 { reading = nil } }),
               onDismiss: reload) {
            if let reading {
                AnnouncementReadSheet(
                    session: session,
                    names: names,
                    announcements: reading,
                    onClose: { self.reading = nil },
                    onChanged: reload
                )
            }
        }
        .sheet(isPresented: $showConsensus, onDismiss: reload) {
            ConsensusSignatureSheet(
                session: session,
                onClose: { showConsensus = false },
                onChanged: reload
            )
        }
    }

    private func row(_ item: TodoItem) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: item.kind.systemImage)
                .foregroundStyle(item.kind.tint)
                .frame(width: 24)
            VStack(alignment: .leading, spacing: 2) {
                Text(item.kind.title)
                    .font(.caption.bold())
                    .foregroundStyle(item.kind.tint)
                Text(headline(item))
                    .font(.callout)
                    .fixedSize(horizontal: false, vertical: true)
                if let detail = item.detail {
                    Text(detail)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }
            }
            Spacer(minLength: 0)
            Image(systemName: "chevron.right")
                .font(.caption)
                .foregroundStyle(.tertiary)
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 8).fill(item.kind.tint.opacity(0.12)))
        .contentShape(Rectangle())
    }

    /// The row's sentence, with the person named as the chat pane would.
    private func headline(_ item: TodoItem) -> String {
        let who = item.fid.map { names.labelWithContact(for: $0) } ?? ""
        switch item.kind {
        case .messageRequest:
            return item.count == 1
                ? String(localized: "\(who) — 1 message")
                : String(localized: "\(who) — \(String(item.count)) messages")
        case .roomInvite:
            return String(localized: "\(item.name ?? String(localized: "A room")) — invitation from \(who)")
        case .teamInvite:
            return String(localized: "\(item.name ?? String(localized: "A team")) — invitation")
        case .teamTransfer:
            return String(localized: "\(item.name ?? String(localized: "A team")) — being handed to you")
        case .consensusChange:
            return String(localized: "\(item.name ?? String(localized: "A team")) changed its consensus")
        case .keyRotation:
            return String(localized: "\(item.name ?? String(localized: "A team")) — members left; rotate the key")
        case .historyRequest:
            return String(localized: "\(who) asks for a conversation's messages")
        case .historyFailed:
            return String(localized: "History from \(who) could not be added")
        case .announcement:
            let group = item.name ?? String(localized: "A group")
            return item.count == 1
                ? String(localized: "\(group) — 1 announcement")
                : String(localized: "\(group) — \(String(item.count)) announcements")
        case .mention:
            let group = item.name ?? String(localized: "A group")
            return item.count == 1
                ? String(localized: "\(group) — 1 message")
                : String(localized: "\(group) — \(String(item.count)) messages")
        }
    }

    private func open(_ item: TodoItem) {
        switch item.kind {
        case .messageRequest: showRequests = true
        case .teamInvite, .teamTransfer: showTeamOffers = true
        case .consensusChange: showConsensus = true
        case .roomInvite: appState.openChat(mode: .room)
        case .keyRotation: appState.openChat(mode: .team)
        case .historyRequest, .historyFailed: appState.openChat(mode: item.chatMode ?? .p2p)
        case .mention:
            if let conversation = item.conversation { appState.openChat(conversation: conversation) }
        case .announcement:
            reading = item.announcements
        }
    }

    private func reload() {
        // Our CID, so a group's `@` of it counts before Chat is opened.
        names.resolve([session.liveFid], session: session)
        items = TodoItem.all(in: session, myCid: names.cid(of: session.liveFid))
        onCount(items.count)
    }

    /// The stores first, then once more after the team answers are
    /// asked for — an offer or consensus change that only the server
    /// knows of yet. Throttled in the session to one query a minute,
    /// unless the Refresh button asked.
    private func refresh(force: Bool = false) {
        reload()
        guard !refreshing else { return }
        refreshing = true
        Task {
            await session.refreshTeamAnswers(force: force)
            reload()
            refreshing = false
        }
    }
}

/// One thing waiting for an answer: Android's `PendingIssue`.
struct TodoItem: Identifiable {
    enum Kind {
        case messageRequest, roomInvite, teamInvite, teamTransfer
        case consensusChange, keyRotation, historyRequest, historyFailed
        case mention, announcement

        var title: String {
            switch self {
            case .messageRequest:  return String(localized: "Message request")
            case .roomInvite:      return String(localized: "Room invitation")
            case .teamInvite:      return String(localized: "Team invitation")
            case .teamTransfer:    return String(localized: "Team handover")
            case .consensusChange: return String(localized: "Consensus change")
            case .keyRotation:     return String(localized: "Key rotation due")
            case .historyRequest:  return String(localized: "History request")
            case .historyFailed:   return String(localized: "History not added")
            case .mention:         return String(localized: "Mentioned you")
            case .announcement:    return String(localized: "Announcement")
            }
        }

        var systemImage: String {
            switch self {
            case .messageRequest:  return "tray.full"
            case .roomInvite:      return "envelope.open"
            case .teamInvite, .teamTransfer: return "person.3.sequence"
            case .consensusChange: return "signature"
            case .keyRotation:     return "key.horizontal"
            case .historyRequest:  return "clock.arrow.circlepath"
            case .historyFailed:   return "exclamationmark.triangle"
            case .mention:         return "at"
            case .announcement:    return "megaphone"
            }
        }

        var tint: Color {
            switch self {
            case .roomInvite: return ChatModeStyle.of(.room).tint
            case .teamInvite, .teamTransfer: return ChatModeStyle.of(.team).tint
            case .historyRequest: return .accentColor
            case .mention: return .red
            case .announcement: return .accentColor
            case .messageRequest, .consensusChange, .keyRotation, .historyFailed: return .orange
            }
        }
    }

    let id: String
    let kind: Kind
    /// The person it is from, when there is one.
    var fid: String?
    /// The room's or team's name.
    var name: String?
    var detail: String?
    var count = 0
    /// The chat page whose banner answers it.
    var chatMode: ImType?
    /// The thread it is answered in, for one that is.
    var conversation: Conversation?
    /// The announcements it asks to be confirmed, oldest first.
    var announcements: [GroupAnnouncement] = []

    /// Every open item, newest kinds of question first as Android lists
    /// them: people, then groups, then housekeeping.
    /// `myCid` is how a group's `@` names the live identity besides its FID.
    @MainActor
    static func all(in session: ActiveSession, myCid: String?) -> [TodoItem] {
        var items: [TodoItem] = []
        // Somebody waiting for an answer from you in a group: first, as
        // the most direct question there is.
        for mention in session.unreadMentions(myCid: myCid) {
            items.append(TodoItem(id: "mention|" + mention.id, kind: .mention,
                                  name: mention.groupName, count: mention.count,
                                  chatMode: mention.conversation.type, conversation: mention.conversation))
        }
        // Announcements waiting to be read and confirmed, a row per group.
        let waiting = Dictionary(grouping: session.unconfirmedAnnouncements(), by: \.conversation.id)
            .values
            .sorted { ($0.first?.message.timestamp ?? 0) < ($1.first?.message.timestamp ?? 0) }
        for group in waiting {
            let conversation = group[0].conversation
            items.append(TodoItem(id: "announcement|" + conversation.id, kind: .announcement,
                                  name: ChatFormat.title(of: conversation), detail: group[0].body,
                                  count: group.count, chatMode: conversation.type,
                                  conversation: conversation, announcements: group))
        }
        for request in (try? session.messageRequests.pending()) ?? [] {
            items.append(TodoItem(id: "request|" + request.fid, kind: .messageRequest,
                                  fid: request.fid, detail: request.lastPreview, count: request.count))
        }
        for invite in (try? session.roomInvites.all()) ?? [] {
            items.append(TodoItem(id: "room|" + invite.roomId, kind: .roomInvite,
                                  fid: invite.from, name: invite.name, chatMode: .room))
        }
        for offer in (try? session.teamOffers.waiting(fid: session.liveFid)) ?? [] {
            items.append(TodoItem(id: "offer|" + offer.teamId,
                                  kind: offer.kind == .invitation ? .teamInvite : .teamTransfer,
                                  name: offer.teamName ?? offer.teamId, chatMode: .team))
        }
        for change in (try? session.consensusSignatures.outstanding()) ?? [] {
            items.append(TodoItem(id: "consensus|" + change.id, kind: .consensusChange,
                                  name: change.teamName ?? change.id, chatMode: .team))
        }
        for rotation in (try? session.keyRotations.outstanding()) ?? [] {
            items.append(TodoItem(id: "rotation|" + rotation.id, kind: .keyRotation,
                                  name: rotation.teamName ?? rotation.id, chatMode: .team))
        }
        for ask in (try? session.historyShares.incoming()) ?? [] {
            items.append(TodoItem(id: "history|" + ask.id, kind: .historyRequest,
                                  fid: ask.from, chatMode: ask.type))
        }
        for share in ((try? session.historyShares.received()) ?? []).filter(\.waitsForRetry) {
            let type = ImType(rawValue: String(share.conversationId.prefix(while: { $0 != "_" })))
            items.append(TodoItem(id: "import|" + share.id, kind: .historyFailed,
                                  fid: share.from, detail: share.lastError, chatMode: type))
        }
        return items
    }

    /// The Todo tile's count.
    @MainActor
    static func count(in session: ActiveSession, myCid: String?) -> Int {
        all(in: session, myCid: myCid).count
    }
}
