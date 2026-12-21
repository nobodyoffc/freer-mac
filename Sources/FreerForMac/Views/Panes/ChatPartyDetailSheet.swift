import SwiftUI
import FCCore
import FCDomain
import FCTransport
import FCUI

/// Who — or what — is on the other end of a conversation.
///
/// **Why routing is the headline section.** The obvious contents of a
/// details page are a name, an id and a member list, and those are here.
/// But the questions that actually go wrong in this app are about
/// *where a party lives*: a `home` map publishes a DOCK as a URL or as a
/// `(sid)` that has to be looked up on chain, and when that resolution
/// fails the symptom is silence — messages that neither send nor arrive,
/// with nothing on screen to say why. So this page shows the raw `home`
/// value, what it resolved to, and whether the poller is actually
/// watching that server. A party whose DOCK will not resolve says so
/// here instead of just being quiet.
///
/// Everything is read-only. It is a place to look, not a place to edit —
/// membership and naming are on-chain acts that belong to their own
/// flows.
struct ChatPartyDetailSheet: View {

    let session: ActiveSession
    let conversation: Conversation
    let onClose: () -> Void

    @State private var party: Party?
    @State private var loadError: String?
    @State private var loading = true

    /// Set while the rating composer is up.
    @State private var rating = false

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            header
            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    if loading {
                        HStack(spacing: 8) {
                            ProgressView().controlSize(.small)
                            Text("Looking up…").foregroundStyle(.secondary)
                        }
                        .padding(.top, 8)
                    }
                    if let loadError {
                        CopyableText(loadError)
                            .font(.callout)
                            .foregroundStyle(.red)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    identitySection
                    if conversation.type == .square {
                        namingSection
                    }
                    routingSection
                    if conversation.type == .p2p {
                        peerSection
                    } else {
                        membersSection
                    }
                    if conversation.type == .team {
                        teamRatingSection
                    }
                    chainSection
                }
                .padding(20)
            }

            Divider()
            HStack {
                if conversation.type == .team {
                    Button {
                        rating = true
                    } label: {
                        Label("Rate", systemImage: "star")
                    }
                    .disabled(!canRateTeam)
                    .help(rateTeamHelp)
                }
                Spacer()
                Button("Done", action: onClose).keyboardShortcut(.defaultAction)
            }
            .padding(12)
        }
        .frame(width: 560, height: 620)
        // A person's page, a group's owner, every member — all FIDs,
        // and a sheet cannot present another sheet through the window's
        // host, so this one installs its own.
        .fidDetailsHost(session: session)
        .sheet(isPresented: $rating) {
            RateRecordSheet(
                session: session,
                kind: .team,
                subjectId: conversation.targetId,
                title: party?.name ?? conversation.displayName ?? String(localized: "Team"),
                owner: party?.owner,
                currentRate: party?.tRate.map(Float.init),
                currentCdd: party?.tCdd,
                onDone: { _ in
                    rating = false
                    // The mean moves only when the chain re-indexes,
                    // so re-read rather than guess at it.
                    Task { await load() }
                },
                onCancel: { rating = false }
            )
        }
        .task { await load() }
    }

    // MARK: - rating

    /// A team's standing, and the ratings behind it.
    ///
    /// Only teams: FEIP18 defines a `rate` op, FEIP19 Square does not —
    /// a square is unmanaged and has no owner to be rated against.
    private var teamRatingSection: some View {
        section(String(localized: "Rating")) {
            RatingSummaryView(tRate: party?.tRate.map(Float.init), tCdd: party?.tCdd)
            RatingHistoryView(
                session: session,
                kind: .team,
                subjectId: conversation.targetId
            )
        }
    }

    /// A team's own owner may not rate it — `OrganizationParser`
    /// discards such a carve after the fee is spent.
    private var canRateTeam: Bool {
        // The owner may open the Rate sheet too: it refuses their own rating
        // but keeps its Records, the same rule as Android.
        !conversation.targetId.isEmpty
            && session.canSign
    }

    private var rateTeamHelp: String {
        if party?.owner == session.liveFid {
            return String(localized: "You own this team, and the protocol ignores a rating from its own owner.")
        }
        if !session.canSign {
            return String(localized: "This identity has no prikey on this Mac, so it cannot sign a rating.")
        }
        return String(localized: "Rate this team 0–5, weighted by the coin-days you spend.")
    }

    // MARK: - chrome

    private var header: some View {
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 3) {
                Text(party?.name ?? conversation.displayName ?? String(localized: "Chat party"))
                    .font(.title3.bold())
                    .lineLimit(1)
                Text(flavourName)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 14)
    }

    private var flavourName: String {
        switch conversation.type {
        case .p2p: return String(localized: "Person")
        case .team: return String(localized: "Team")
        case .square: return String(localized: "Square")
        case .room: return String(localized: "Room")
        }
    }

    // MARK: - sections

    private var identitySection: some View {
        section(String(localized: "Identity")) {
            if let team = party?.team, let logo = team.logo {
                // FEIP18 Logo rule 3: only the current owner's own Image is the logo.
                CoverView(session: session, imageId: logo, title: String(localized: "Logo")) { publisher in
                    team.showsLogo(publishedBy: publisher)
                        ? nil
                        : String(localized: "Not shown: the logo image \(logo.elidingMiddle(head: 8, tail: 6)) was not published by this team's current owner.")
                }
                .padding(.bottom, 8)
            }
            row(conversation.type == .p2p ? "FID" : String(localized: "Group id")) {
                if conversation.type == .p2p {
                    // Only a person has a `Freer` behind them. A team,
                    // square or room id looks like a FID and is not
                    // one — offering its details page would open a
                    // page about a record that cannot exist.
                    FidBadge(conversation.targetId, font: .body, head: 10, tail: 10)
                } else {
                    CopyableText.elidingMiddle(conversation.targetId, head: 10, tail: 10, font: .body)
                }
            }
            if let desc = party?.desc, !desc.isEmpty {
                row(String(localized: "Description")) {
                    Text(desc).fixedSize(horizontal: false, vertical: true)
                }
            }
            if let owner = party?.owner, !owner.isEmpty {
                row(String(localized: "Owner")) {
                    FidBadge(owner, font: .body)
                }
            }
            if let pubkey = party?.pubkey, !pubkey.isEmpty {
                row(String(localized: "Pubkey")) {
                    CopyableText.elidingMiddle(pubkey, head: 10, tail: 10, font: .caption.monospaced())
                }
            }
        }
    }

    /// Where this party's messages rest, and whether we can get there.
    private var routingSection: some View {
        section(String(localized: "Routing")) {
            row("DOCK") {
                if let dock = party?.resolvedDock {
                    VStack(alignment: .leading, spacing: 3) {
                        CopyableText(dock, font: .body)
                        if party?.dockIsOurs == true {
                            caption(String(localized: "This is your own DOCK — messages here are stored locally, not forwarded."))
                        }
                        if party?.dockIsPolled == true {
                            caption(String(localized: "Polled for incoming messages."))
                        } else if conversation.type != .p2p {
                            caption(
                                String(localized: "Not currently polled. Refresh the group list so this DOCK is registered."),
                                warning: true
                            )
                        }
                    }
                } else if party?.rawDock != nil {
                    VStack(alignment: .leading, spacing: 3) {
                        CopyableText(String(localized: "Could not be resolved")).foregroundStyle(.red)
                        caption(
                            String(localized: """
                                The party publishes a DOCK, but it could not be turned into an address. \
                                Messages to them cannot be sent or received until it resolves.
                                """),
                            warning: true
                        )
                    }
                } else {
                    Text("None published").foregroundStyle(.secondary)
                }
            }

            if let raw = party?.rawDock, raw != party?.resolvedDock {
                row(String(localized: "Published as")) {
                    VStack(alignment: .leading, spacing: 3) {
                        CopyableText.elidingMiddle(raw, head: 12, tail: 10, font: .caption.monospaced())
                        // The distinction that explains a whole class of
                        // failure: a SID needs a chain lookup, a URL
                        // does not.
                        caption(
                            HomeServiceResolver.extractSid(raw) != nil
                                ? String(localized: "A service id — resolved to an address by looking it up on chain.")
                                : String(localized: "A direct address.")
                        )
                    }
                }
            }

            if let home = party?.home, !home.isEmpty {
                row(String(localized: "Home")) {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(home.keys.sorted(), id: \.self) { key in
                            HStack(alignment: .firstTextBaseline, spacing: 8) {
                                Text(key)
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                                    .frame(width: 130, alignment: .leading)
                                VStack(alignment: .leading, spacing: 1) {
                                    CopyableText.elidingMiddle(
                                        home[key] ?? "", head: 10, tail: 8, font: .caption.monospaced()
                                    )
                                    if let resolved = party?.resolvedHome[key],
                                       resolved != home[key] {
                                        Text("→ \(resolved)")
                                            .font(.caption2)
                                            .foregroundStyle(.tertiary)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /// Square only: the auction that stands in place of an owner.
    ///
    /// **This is the section a square's details were missing.** Every
    /// other flavour answers "who is in charge here" with a FID — a
    /// room's owner, a team's owner — and a square answers it with a
    /// number: whoever destroys more coin-days than the last change did
    /// may rename it. Showing the members and the routing while leaving
    /// that number off the page left the one fact that actually governs
    /// a square invisible, and `namers` unexplained wherever it did
    /// appear.
    private var namingSection: some View {
        section(String(localized: "Naming")) {
            row(String(localized: "Anyone may rename")) {
                Text("This square has no owner")
                    .foregroundStyle(.secondary)
            }
            row(String(localized: "Price of the next")) {
                if let cdd = party?.cddToUpdate, cdd > 0 {
                    Text("More than \(cdd) CD").monospacedDigit()
                } else {
                    Text("1 CD — never renamed").foregroundStyle(.secondary)
                }
            }
            if let last = party?.namers.last, !last.isEmpty {
                row(String(localized: "Named last by")) {
                    HStack(spacing: 6) {
                        FidBadge(last, font: .body)
                        if last == session.liveFid {
                            Text("you")
                                .font(.caption2)
                                .padding(.horizontal, 5).padding(.vertical, 1)
                                .background(Capsule().fill(Color.accentColor.opacity(0.18)))
                        }
                    }
                }
            }
            if let namers = party?.namers, namers.count > 1 {
                row(String(localized: "Renamed")) {
                    Text("\(namers.count) times").monospacedDigit()
                }
            }
            caption(
                party?.cddToUpdate ?? 0 > 0
                ? String(localized: "Coin-days are value that has sat still, and destroying them is what a rename costs. Each one raises the price of the next, so a name gets harder to take the more it has been fought over.")
                : String(localized: "Coin-days are value that has sat still, and destroying them is what a rename costs. Nobody has renamed this square yet, so the first change is as cheap as any carve — and sets the price of the one after it.")
            )
        }
    }

    /// P2P only: what we last observed about the person.
    private var peerSection: some View {
        section(String(localized: "Presence")) {
            row(String(localized: "Last seen")) {
                Text(party?.lastSeen.map(Self.stamp.string(from:)) ?? String(localized: "Never"))
                    .foregroundStyle(party?.lastSeen == nil ? .secondary : .primary)
            }
            row(String(localized: "Last delivered by")) {
                Text(party?.lastDeliveryMethod ?? "—").foregroundStyle(.secondary)
            }
            row(String(localized: "Direct FUDP")) {
                Text(party?.fudpReachable == true ? "Registered" : "Not registered")
                    .foregroundStyle(.secondary)
            }
        }
    }

    private var membersSection: some View {
        section(String(localized: "Members\(party.map { " (\($0.members.count))" } ?? "")")) {
            if let members = party?.members, !members.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(members, id: \.self) { fid in
                        HStack(spacing: 6) {
                            FidBadge(fid, font: .caption.monospaced(), head: 10, tail: 8)
                            if fid == session.liveFid {
                                Text("you")
                                    .font(.caption2)
                                    .padding(.horizontal, 5).padding(.vertical, 1)
                                    .background(Capsule().fill(Color.accentColor.opacity(0.18)))
                            }
                        }
                    }
                }
            } else {
                Text("No member list synced yet.").foregroundStyle(.secondary)
            }
        }
    }

    private var chainSection: some View {
        section(String(localized: "Record")) {
            if conversation.type != .p2p {
                row(String(localized: "You are")) {
                    Text(party?.weAreMember == true ? "A member" : "Not a member")
                        .foregroundStyle(party?.weAreMember == true ? .primary : .secondary)
                }
            }
            if let height = party?.lastHeight {
                row(String(localized: "Last change at height")) { Text("\(height)").monospacedDigit() }
            }
            if let txid = party?.lastTxId, !txid.isEmpty {
                row(String(localized: "Last transaction")) {
                    CopyableText.elidingMiddle(txid, head: 10, tail: 10, font: .caption.monospaced())
                }
            }
            row(String(localized: "Messages here")) {
                Text("\(party?.messageCount ?? 0)").monospacedDigit()
            }
        }
    }

    // MARK: - building blocks

    private func section<Content: View>(
        _ title: String, @ViewBuilder content: () -> Content
    ) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title)
                .font(.caption)
                .fontWeight(.semibold)
                .textCase(.uppercase)
                .tracking(0.5)
                .foregroundStyle(.secondary)
            VStack(alignment: .leading, spacing: 10) {
                content()
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: 8)
                    .fill(Color(NSColor.controlBackgroundColor))
            )
        }
    }

    private func row<Content: View>(
        _ label: String, @ViewBuilder content: () -> Content
    ) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(width: 130, alignment: .leading)
            content()
            Spacer(minLength: 0)
        }
    }

    private func caption(_ text: String, warning: Bool = false) -> some View {
        Text(text)
            .font(.caption2)
            .foregroundStyle(warning ? Color.orange : Color.secondary)
            .fixedSize(horizontal: false, vertical: true)
    }

    private static let stamp: DateFormatter = {
        let f = DateFormatter()
        f.dateStyle = .medium
        f.timeStyle = .short
        return f
    }()

    // MARK: - loading

    private func load() async {
        let loaded = await Party.load(session: session, conversation: conversation)
        await MainActor.run {
            loading = false
            switch loaded {
            case .success(let party): self.party = party
            case .failure(let error): self.loadError = String(describing: error)
            }
        }
    }
}

// MARK: - the model

/// Everything the sheet shows, gathered once.
///
/// Assembled off the view so the lookups — a chain read for a P2P
/// party's `home`, a SID resolution, a registry query — happen in one
/// place and the view stays a rendering of a value.
struct Party {

    var name: String?
    var desc: String?
    var owner: String?
    var pubkey: String?

    var home: [String: String]?
    /// Every home entry we could turn into an address, keyed the same.
    var resolvedHome: [String: String] = [:]
    /// The raw `home` value under the DOCK key, before resolution.
    var rawDock: String?
    var resolvedDock: String?
    var dockIsOurs = false
    /// Whether the poller currently has this DOCK registered.
    var dockIsPolled = false

    var members: [String] = []
    var weAreMember = false

    // Team only
    /// The team record, for its logo and the FEIP18 Logo rule.
    var team: Team?
    /// The team's CDD-weighted mean rating, and the coin-days behind
    /// it. FEIP18 defines the same `rate` op the Construct four do;
    /// a square does not, which is why these are team-only.
    var tRate: Double?
    var tCdd: Int64?

    // Square only
    /// Who has named this square, oldest first. A history, not a role.
    var namers: [String] = []
    /// What the last change to this square destroyed, in coin-days —
    /// and therefore what the next one has to beat.
    var cddToUpdate: Int64?

    var lastHeight: Int64?
    var lastTxId: String?
    var messageCount = 0

    // P2P only
    var lastSeen: Date?
    var lastDeliveryMethod: String?
    var fudpReachable = false

    static func load(
        session: ActiveSession, conversation: Conversation
    ) async -> Result<Party, Error> {
        var party = Party()
        let id = conversation.targetId

        do {
            switch conversation.type {
            case .p2p:
                // A person's home is on chain, so this is the one
                // flavour that needs the network to answer at all.
                let freer = try? await DirectoryService(fapi: session.fapi).freer(byId: id)
                party.home = freer?.home
                party.pubkey = freer?.pubkey
                party.name = (try? session.contacts.get(fid: id))??.name
                if let peer = (try? session.peers.get(fid: id)) ?? nil {
                    party.lastSeen = peer.lastSeenAt.map {
                        Date(timeIntervalSince1970: Double($0) / 1000)
                    }
                    party.lastDeliveryMethod = peer.lastDeliveryMethod?.rawValue
                    party.fudpReachable = peer.fudpReachable ?? false
                }

            case .team:
                let team = try session.teams.get(id: id)
                party.team = team
                party.name = team?.stdName
                party.desc = team?.desc
                party.owner = team?.owner
                party.home = team?.home
                party.members = team?.members ?? []
                party.tRate = team?.tRate
                party.tCdd = team?.tCdd
                party.lastHeight = team?.lastHeight
                party.lastTxId = team?.lastTxId

            case .square:
                let square = try session.squares.get(id: id)
                party.name = square?.name
                party.desc = square?.desc
                party.home = square?.home
                party.members = square?.members ?? []
                party.lastHeight = square?.lastHeight
                party.lastTxId = square?.lastTxId
                // No owner to read: a square has none. What stands in
                // its place is the coin-day price of the next change and
                // the list of who has paid it before, and those are the
                // two facts a square's details were missing.
                party.namers = square?.namers ?? []
                party.cddToUpdate = square?.cddToUpdate

            case .room:
                let room = try session.rooms.get(id: id)
                party.name = room?.name
                party.desc = room?.desc
                party.owner = room?.owner
                party.home = room?.home
                party.members = room?.members ?? []
            }

            party.weAreMember = party.members.contains(session.liveFid)
            party.messageCount = (try? session.messages.count(in: conversation.id)) ?? 0

            // One round trip for the whole home map, rather than one per
            // service — see `HomeServiceResolver.resolveBatch`.
            if let home = party.home, !home.isEmpty {
                party.resolvedHome = await session.homeServices.resolveBatch(home)
                party.rawDock = home[ServiceName.dock]
                party.resolvedDock = party.resolvedHome[ServiceName.dock]
            }
            if let dock = party.resolvedDock {
                party.dockIsOurs = await session.dockRegistry.isOwnDock(dock)
            }
            // A P2P party's messages rest on *our* DOCK, so the question
            // "is it polled" is about ours, not theirs.
            party.dockIsPolled = await session.dockRegistry.dockUrl(
                forTarget: id, type: conversation.type
            ) != nil

            return .success(party)
        } catch {
            return .failure(error)
        }
    }
}
