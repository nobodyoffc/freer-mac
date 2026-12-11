import SwiftUI
import FCCore
import FCDomain
import FCUI

/// Who is in this room, team or square — and, for whoever may change
/// that, how.
///
/// **The three memberships are three different things, and the sheet
/// says which.** A room's list is the owner's own copy and exists
/// nowhere else; a team's and a square's are on the chain, which makes
/// them public, authoritative, and expensive to change. So a room owner
/// removes somebody here and now, while a team owner's dismissal is a
/// transaction that says so before it is signed.
///
/// **Removing somebody is not the same as un-telling them.** Everyone
/// removed keeps every key they were ever given and everything those
/// keys open. For a room, removal rotates the key as part of the
/// operation, which is what makes it mean "from here on"; for a team,
/// the carve and the rotation are two separate acts and the sheet says
/// so rather than implying the first did the second.
///
/// **A team has three roles and the sheet offers each one its own
/// acts**, as the indexer allows them: any manager invites, withdraws an
/// invitation and dismisses; only the owner appoints managers and takes
/// the role back. The owner is always a manager and can be neither
/// dismissed nor demoted.
struct MemberListSheet: View {

    @Environment(\.inspectFid) private var inspectFid

    let session: ActiveSession
    let style: ChatModeStyle
    let conversation: Conversation
    /// The chat pane's CIDs, so a row reads as a name where the chain
    /// has published one, and the search finds it by that name.
    let names: ChatNameBook
    let onClose: () -> Void
    let onChanged: () -> Void

    @State private var members: [String] = []
    /// What the search field holds. Only narrows the rows drawn — every
    /// act and every count still sees the whole membership.
    @State private var query = ""
    /// What the address book knows of each member, for the search —
    /// read once per membership rather than per keystroke.
    @State private var contactKeys: [String: [String]] = [:]
    @State private var owner: String?
    @State private var managers: [String] = []
    /// Who has renamed a square. A **history**, not a role — kept apart
    /// from `managers` because chipping them "manager" would claim a
    /// privilege a square does not have: anyone may rename one who
    /// outbids the standing coin-day price.
    @State private var namers: [String] = []
    /// Members the chain lists as not having agreed to the team's
    /// current consensus. Read straight off the record — there is no
    /// list of who *has* agreed and no per-member signature stored, so
    /// this negative set is the only answer anybody has.
    @State private var notAgreed: [String] = []
    /// Invited to the team and not yet joined — the chain's list, which
    /// a manager can withdraw from.
    @State private var invitees: [String] = []
    /// Who the team is on offer to, if anyone.
    @State private var transferee: String?
    @State private var teamName: String?
    @State private var isOwner = false
    /// The owner or one of a team's managers. For a room, the owner.
    @State private var isManager = false
    @State private var pick: FidPickerRequest?
    /// What the open picker is choosing for. One picker, because two
    /// `.sheet(item:)`s on one view do not reliably present.
    @State private var pickPurpose: PickPurpose = .add
    @State private var addFid = ""
    @State private var working = false
    @State private var error: String?
    @State private var note: String?

    private enum PickPurpose {
        case add
        case appoint
        case demote
    }

    /// Members the owner could make managers: not the owner, not one already.
    private var appointable: [String] {
        members.filter { canAppoint($0) }
    }

    /// Managers the owner could demote: everyone but the owner.
    private var demotable: [String] {
        members.filter { canDemote($0) }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text("Members of this \(style.noun)").font(.title3.bold())
                Spacer()
                if style.mode == .team, isOwner {
                    // Android's "Appoint managers" takes a list in one
                    // carve; the row buttons below take one at a time.
                    Button("Appoint managers…") {
                        pickPurpose = .appoint
                        pick = .many(
                            title: String(localized: "Appoint managers"),
                            subtitle: String(localized: "Managers may invite, withdraw invitations and dismiss members. One carve for everyone chosen."),
                            confirmTitle: String(localized: "Appoint"),
                            pool: appointable
                        )
                    }
                    .disabled(working || appointable.isEmpty)
                    .help(appointable.isEmpty
                          ? "Every member is already a manager"
                          : "Make several members managers in one carve")
                    Button("Remove managers…") {
                        pickPurpose = .demote
                        pick = .many(
                            title: String(localized: "Remove managers"),
                            subtitle: String(localized: "They stay members. One carve for everyone chosen."),
                            confirmTitle: String(localized: "Remove"),
                            pool: demotable
                        )
                    }
                    .disabled(working || demotable.isEmpty)
                    .help(demotable.isEmpty
                          ? "Nobody but the owner is a manager"
                          : "Take the manager role from several members in one carve")
                }
                Button("Done", action: onClose).keyboardShortcut(.defaultAction)
            }

            Text(membershipNote)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            if members.count >= MemberSearch.threshold {
                HStack {
                    Text(shown.count == members.count
                         ? "\(members.count) members"
                         : "\(shown.count) of \(members.count) members")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    SearchField(String(localized: "Search name, FID…"), text: $query, minWidth: 160, maxWidth: 240)
                }
            }

            list

            if style.mode == .team {
                teamExtras
            }

            // Label only: a nobody member's consent can be given by anyone,
            // but counting it is the protocol's business, not this sheet's.
            NobodyBanner(
                shown: style.mode == .team && !NobodyRegistry.shared.nobodies(among: members).isEmpty,
                message: NobodyText.consensus
            )

            if isManager, style.mode != .square {
                addRow
            }

            if let note {
                Text(note).font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let error {
                CopyableText(error, font: .caption).foregroundStyle(.red)
            }
        }
        .padding(20)
        .frame(width: 580, height: style.mode == .team ? 560 : 460)
        // Every row is a FID, and a sheet cannot present another sheet
        // through the window's host — so this one installs its own.
        .fidDetailsHost(session: session)
        .onAppear(perform: load)
        .sheet(item: $pick) { request in
            FidPickerSheet(session: session, request: request) { picked in
                pick = nil
                switch pickPurpose {
                case .add: add(picked.map(\.fid))
                case .appoint: appoint(picked.map(\.fid))
                case .demote: demote(picked.map(\.fid))
                }
            } onCancel: {
                pick = nil
            }
        }
        .task(id: members) {
            names.resolve(members, session: session)
            contactKeys = MemberSearch.contactKeys(members, session: session)
            let directory = session.directory
            await NobodyRegistry.shared.resolve(members, retryFailed: false) { fids in
                await directory.nobodyFids(among: fids)
            }
        }
    }

    /// Where this membership actually lives, said once, at the top.
    private var membershipNote: String {
        switch style.mode {
        case .room:
            return String(localized: "Nothing about this room is on the chain. The owner's copy is the membership, and everyone else holds what the owner last told them.")
        case .team:
            var note = String(localized: "This membership is on the chain: it is public, and every change to it is a transaction.")
            if !notAgreed.isEmpty {
                // The negative set, stated as what it is. There is no
                // list of who *has* agreed, so "not agreed" is the only
                // fact available — and it clears itself when each
                // member carves their own agreement.
                note += String(localized: " \(String(notAgreed.count)) member(s) have not yet agreed to the current consensus document; until they carve an agreement of their own, what they signed and what this team runs on are two different documents.")
            }
            return note
        case .square:
            return String(localized: "A square's membership is on the chain and open — anyone may join, which is why there is no key and nothing here is encrypted. Nobody is in charge either: whoever destroys the most coin-days names it, and \"named it\" marks the ones who have.")
        case .p2p:
            return ""
        }
    }

    /// The members the search leaves showing.
    private var shown: [String] {
        MemberSearch.filter(members, by: query) { fid in
            [names.cid(of: fid)].compactMap { $0 } + (contactKeys[fid] ?? [])
        }
    }

    private var list: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                ForEach(shown, id: \.self) { fid in
                    HStack(spacing: 8) {
                        Button { inspectFid(fid) } label: {
                            FidAvatarView(fid: fid, size: 24)
                        }
                        .buttonStyle(.plain)
                        .help("Show this FID's details, standing and ratings")
                        FidBadge(fid, name: names.cid(of: fid), font: .callout)
                        ContactLabelText(fid: fid, names: names, font: .callout)
                        if fid == owner { ChatChip("owner", color: style.tint) }
                        if managers.contains(fid) { ChatChip("manager", color: .secondary) }
                        if namers.contains(fid) { ChatChip(String(localized: "named it"), color: .secondary) }
                        if notAgreed.contains(fid) { ChatChip(String(localized: "not agreed"), color: .orange) }
                        if fid == session.liveFid { ChatChip("you", color: .secondary) }
                        Spacer()
                        if canAppoint(fid) {
                            Button("Make manager") { appoint(fid) }
                                .buttonStyle(.borderless)
                                .font(.caption)
                                .disabled(working)
                                .help("A manager may invite, withdraw invitations and dismiss members. A carve.")
                        }
                        if canDemote(fid) {
                            Button("Remove as manager") { demote(fid) }
                                .buttonStyle(.borderless)
                                .font(.caption)
                                .disabled(working)
                                .help("They stay a member. A carve.")
                        }
                        if canSendKey(fid) {
                            Button("Send the key") { sendKey(to: fid) }
                                .buttonStyle(.borderless)
                                .font(.caption)
                                .disabled(working)
                                .help("Hand this member the team's current key. Nothing is rotated — everyone else keeps reading as before.")
                        }
                        if canRemove(fid) {
                            Button("Remove") { remove(fid) }
                                .buttonStyle(.borderless)
                                .font(.caption)
                                .disabled(working)
                        }
                    }
                    .padding(.vertical, 5)
                    Divider()
                }
                if members.isEmpty {
                    Text("No members listed.").font(.caption).foregroundStyle(.secondary)
                } else if shown.isEmpty {
                    Label("No member matches “\(query)”", systemImage: "magnifyingglass")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .padding(.vertical, 5)
                }
            }
        }
    }

    /// A team's pending invitations and any transfer on offer. Both are
    /// chain state that says who *may* be in the team, which is why they
    /// sit apart from the members rather than among them.
    @ViewBuilder
    private var teamExtras: some View {
        if let transferee {
            HStack(spacing: 6) {
                Image(systemName: "arrow.left.arrow.right").foregroundStyle(.orange)
                Text("On offer to").font(.caption)
                FidBadge(transferee, font: .caption)
                Text("— nothing changes until they take it over.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        if !invitees.isEmpty {
            VStack(alignment: .leading, spacing: 4) {
                Text("Invited, not yet joined")
                    .font(.caption).fontWeight(.semibold)
                    .textCase(.uppercase).tracking(0.5)
                    .foregroundStyle(.secondary)
                ScrollView {
                    VStack(alignment: .leading, spacing: 0) {
                        ForEach(invitees, id: \.self) { fid in
                            HStack(spacing: 8) {
                                FidAvatarView(fid: fid, size: 20)
                                FidBadge(fid, font: .caption)
                                Spacer()
                                if isManager {
                                    Button("Remind") { remind([fid]) }
                                        .buttonStyle(.borderless)
                                        .font(.caption)
                                        .disabled(working)
                                        .help("Send them the invitation notice again. Free — nothing is carved.")
                                    Button("Withdraw") { withdraw(fid) }
                                        .buttonStyle(.borderless)
                                        .font(.caption)
                                        .disabled(working)
                                        .help("Take the invitation back. A carve.")
                                }
                            }
                            .padding(.vertical, 3)
                        }
                    }
                }
                .frame(maxHeight: 84)
            }
        }
    }

    private var addRow: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 8) {
                TextField("FID, CID or name", text: $addFid)
                    .fieldInputStyle()
                    .onSubmit(submitAdd)
                Button {
                    findToAdd()
                } label: {
                    Label("Find…", systemImage: "person.crop.circle.badge.plus")
                }
                .disabled(working)
                Button(style.mode == .team ? "Invite (carve)" : "Add", action: submitAdd)
                    .disabled(working || addInput.isEmpty)
            }
            Text(style.mode == .team
                 ? "An invitation is a transaction, and it is only an invitation: they still have to join themselves. Each person invited is sent a notice so they know to look."
                 : "They are invited straight away, and the invitation carries this room's current key sealed to them. Someone whose pubkey we don't have is invited without one and has to ask.")
                .font(.caption2)
                .foregroundStyle(.tertiary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var addInput: String {
        addFid.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// A FID goes straight in. Anything else — a CID, a name, part of
    /// one — is a search: inviting it as typed would carve (or seal a
    /// key to) an address that does not exist, so it opens the picker
    /// with the chain already searched for it.
    private func submitAdd() {
        let input = addInput
        guard !input.isEmpty, !working else { return }
        if PayeeResolver.isFid(input) {
            add([input])
        } else {
            findToAdd()
        }
    }

    /// Opens the picker seeded with whatever is in the field; a
    /// non-empty seed runs the chain search on appear.
    private func findToAdd() {
        pickPurpose = .add
        pick = style.mode == .team
            ? .many(
                title: String(localized: "Invite to this team"),
                subtitle: String(localized: "An invitation is a carve. They still have to join, agreeing to the team's consensus."),
                confirmTitle: String(localized: "Invite"),
                initialQuery: addInput,
                pool: nil,
                excluded: Set(members)
            )
            : .many(
                title: String(localized: "Add to this room"),
                subtitle: String(localized: "They are invited straight away, with this room's current key sealed to them."),
                confirmTitle: String(localized: "Add"),
                initialQuery: addInput,
                pool: nil,
                excluded: Set(members)
            )
    }

    /// A room's owner removes; a team's owner **or any manager**
    /// dismisses, by carve. Never the owner, never yourself, and never
    /// from a square, which has no such thing.
    private func canRemove(_ fid: String) -> Bool {
        guard fid != session.liveFid, fid != owner else { return false }
        switch style.mode {
        case .room: return isOwner
        case .team: return isManager
        case .square, .p2p: return false
        }
    }

    /// Only the owner appoints, and only a member who is not one already.
    private func canAppoint(_ fid: String) -> Bool {
        style.mode == .team && isOwner && fid != owner && !managers.contains(fid)
    }

    private func canDemote(_ fid: String) -> Bool {
        style.mode == .team && isOwner && fid != owner && managers.contains(fid)
    }

    /// A team owner can hand any member the current key.
    ///
    /// **Teams only, and it is not an oversight that a room has no such
    /// button.** A room's key travels inside the `ROOM_INFO` that also
    /// carries the membership — the two are applied together or not at
    /// all — so the room's version of this is "Share the room's
    /// details". A team's membership comes from the chain and is not
    /// ours to announce, which leaves the key on its own.
    ///
    /// This is the gap a new member falls into: they join on the chain,
    /// the owner sees them at the next sync, and nothing has given them
    /// the key yet. They can ask for it, and this is the owner's way to
    /// answer before they have to.
    private func canSendKey(_ fid: String) -> Bool {
        guard isOwner, style.mode == .team, fid != session.liveFid else { return false }
        return (try? session.symkeys.has(entityId: conversation.targetId)) ?? false
    }

    // MARK: - actions

    private func load() {
        do {
            switch style.mode {
            case .room:
                let room = try session.rooms.get(id: conversation.targetId)
                members = room?.members ?? []
                owner = room?.owner
                managers = []
                namers = []
                notAgreed = []
                isOwner = room?.isOwner(session.liveFid) ?? false
                isManager = isOwner
            case .team:
                apply(try session.teams.get(id: conversation.targetId))
            case .square:
                let square = try session.squares.get(id: conversation.targetId)
                members = square?.members ?? []
                owner = nil
                managers = []
                namers = square?.namers ?? []
                notAgreed = []
                isOwner = false
            case .p2p:
                members = []
                notAgreed = []
            }
            error = nil
        } catch {
            self.error = String(describing: error)
        }
    }

    private func apply(_ team: Team?) {
        members = team?.members ?? []
        owner = team?.owner
        managers = team?.managers ?? []
        namers = []
        notAgreed = team?.notAgreeMembers ?? []
        invitees = team?.invitees ?? []
        transferee = (team?.transferee ?? "").isEmpty ? nil : team?.transferee
        teamName = team?.displayName
        isOwner = team?.isOwner(session.liveFid) ?? false
        isManager = team.map { TeamGovernance.canManage($0, session.liveFid) } ?? false
    }

    private func add(_ fids: [String]) {
        let wanted = fids.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        guard !wanted.isEmpty else { return }
        working = true
        error = nil
        Task {
            // A nobody member is a member anyone can be.
            guard await NobodyGate.confirm(
                wanted, style.mode == .team ? .team : .room, session: session
            ) else {
                await MainActor.run { working = false }
                return
            }
            do {
                switch style.mode {
                case .room:
                    let service = try session.roomService
                    let (added, outbound, unreachable) = try service.addMembers(
                        wanted, to: conversation.targetId, as: session.liveFid,
                        pubkeys: { f in try session.knownPubkey(of: f) },
                        homes: { f in try session.knownHome(of: f) }
                    )
                    try session.roomConversations.sync(conversation.targetId)
                    try queue(outbound)
                    await MainActor.run {
                        note = summary(added: added, outbound: outbound, unreachable: unreachable)
                    }
                case .team:
                    // Planned against the chain first. Somebody already
                    // invited is not carved again — the set would not
                    // change — but they are reminded, which is free and
                    // is the only way to nudge an invitation that was
                    // missed. Android does the same.
                    let plan = await session.planTeamInvite(teamId: conversation.targetId, fids: wanted)
                    var lines: [String] = []
                    if !plan.isEmpty {
                        let txid = try await session.carveTeamInviteOnChain(
                            teamId: conversation.targetId, fids: plan.toInvite
                        )
                        lines.append(String(localized: "Invitation broadcast — tx \(txid.elidingMiddle(head: 8, tail: 8)). They appear once they join and you refresh."))
                    } else if plan.alreadyInvited.isEmpty {
                        throw TeamConsensusFailure.nobodyNewToInvite(
                            alreadyIn: plan.alreadyIn, alreadyInvited: []
                        )
                    }
                    if !plan.alreadyIn.isEmpty {
                        lines.append(String(localized: "\(String(plan.alreadyIn.count)) already in the team."))
                    }
                    // After the carve, a notice that cannot be queued is
                    // a line in the summary, not a failure: the invitation
                    // itself is already on its way.
                    let told = try? await session.queueTeamNotices(
                        .invitation, teamId: conversation.targetId, teamName: teamName,
                        to: plan.toInvite + plan.alreadyInvited
                    )
                    _ = try? await session.courier.drainOutbox(as: session.liveFid)
                    if !plan.alreadyInvited.isEmpty {
                        lines.append(String(localized: "\(String(plan.alreadyInvited.count)) already invited — reminded, nothing carved."))
                    }
                    if let told, !told.unreachable.isEmpty {
                        lines.append(String(localized: "\(String(told.unreachable.count)) could not be sent a notice: no published pubkey."))
                    } else if told == nil {
                        lines.append(String(localized: "No notice could be sent, so tell them yourself."))
                    }
                    await MainActor.run { note = lines.joined(separator: " ") }
                case .square, .p2p:
                    break
                }
                await MainActor.run {
                    addFid = ""
                    working = false
                    load()
                    onChanged()
                }
            } catch {
                await MainActor.run {
                    working = false
                    self.error = String(describing: error)
                }
            }
        }
    }

    /// What just happened, said plainly — including the case the owner
    /// most needs told about: somebody who is now in the room and has
    /// nowhere for an invitation to wait. They will not hear about this
    /// room until they publish a DOCK and the owner shares its details
    /// again, and saying nothing would read as an invitation that was
    /// sent.
    private func summary(added: [String], outbound: [ImMessage], unreachable: [String]) -> String {
        guard !added.isEmpty else { return String(localized: "Already a member.") }
        var lines = ["Added. \(outbound.count) notification(s) queued."]
        if !unreachable.isEmpty {
            lines.append(
                String(localized: "\(String(unreachable.count)) member(s) publish no DOCK, so there is nowhere to leave one for them — they are in the room, and you can share its details again once they have a server.")
            )
        }
        return lines.joined(separator: " ")
    }

    /// Re-send the invitation notice. Free: the invitation is already on
    /// the chain, and this only tells them to look.
    private func remind(_ fids: [String]) {
        working = true
        error = nil
        Task {
            do {
                let told = try await session.queueTeamNotices(
                    .invitation, teamId: conversation.targetId, teamName: teamName, to: fids
                )
                _ = try? await session.courier.drainOutbox(as: session.liveFid)
                await MainActor.run {
                    working = false
                    note = told.queued.isEmpty
                        ? String(localized: "Nothing sent: they have never published a pubkey to seal a notice to.")
                        : String(localized: "Reminder queued.")
                }
            } catch {
                await MainActor.run {
                    working = false
                    self.error = String(describing: error)
                }
            }
        }
    }

    private func withdraw(_ fid: String) {
        carve(String(localized: "Withdrawal")) {
            try await session.carveTeamWithdrawInvitationOnChain(teamId: conversation.targetId, fids: [fid])
        }
    }

    private func appoint(_ fid: String) {
        appoint([fid])
    }

    /// One `appoint` carve for every FID chosen. The session drops any
    /// the parser would skip, so the carve names only who it changes.
    private func appoint(_ fids: [String]) {
        guard !fids.isEmpty else { return }
        Task {
            // A nobody manager is a manager anyone can be.
            guard await NobodyGate.confirm(fids, .team, session: session) else { return }
            await MainActor.run {
                carve(fids.count == 1 ? String(localized: "Appointment") : String(localized: "Appointment of \(String(fids.count)) managers")) {
                    try await session.carveTeamAppointOnChain(teamId: conversation.targetId, fids: fids)
                }
            }
        }
    }

    private func demote(_ fid: String) {
        demote([fid])
    }

    /// One `cancel appointment` carve for every FID chosen; the session
    /// drops any who are not managers, and the owner.
    private func demote(_ fids: [String]) {
        guard !fids.isEmpty else { return }
        carve(fids.count == 1 ? String(localized: "Cancellation") : String(localized: "Removal of \(String(fids.count)) managers")) {
            try await session.carveTeamCancelAppointmentOnChain(teamId: conversation.targetId, fids: fids)
        }
    }

    /// One team carve, reported the one way. The list is not changed
    /// here: it is the chain's, and it changes when the carve confirms
    /// and the Teams tab refreshes.
    private func carve(_ what: String, _ body: @escaping () async throws -> String) {
        working = true
        error = nil
        note = nil
        Task {
            do {
                let txid = try await body()
                await MainActor.run {
                    working = false
                    note = String(localized: "\(what) broadcast — tx \(txid.elidingMiddle(head: 8, tail: 8)). This list changes once it confirms and you refresh.")
                    onChanged()
                }
            } catch {
                await MainActor.run {
                    working = false
                    self.error = String(describing: error)
                }
            }
        }
    }

    /// Hand one team member the current key. **Owner only, and the
    /// check is the service's** — see ``TeamKeyService``.
    private func sendKey(to fid: String) {
        Task {
            // The key sealed to a nobody is a key everyone holds.
            guard await NobodyGate.confirm([fid], .team, session: session) else { return }
            sendKeyConfirmed(to: fid)
        }
    }

    private func sendKeyConfirmed(to fid: String) {
        working = true
        error = nil
        do {
            let keyed = try session.teamKeys.shareCurrent(
                of: conversation.targetId,
                to: [fid],
                as: session.liveFid,
                pubkeys: { f in try session.knownPubkey(of: f) },
                homes: { f in try session.knownHome(of: f) }
            )
            try queue(keyed.outbound)
            note = keyed.outbound.isEmpty
                ? String(localized: "Nothing to send: we have no pubkey for them, or they publish no DOCK to leave it at.")
                : String(localized: "Key v\(String(keyed.version)) queued for them.")
        } catch {
            self.error = String(describing: error)
        }
        working = false
    }

    private func remove(_ fid: String) {
        working = true
        error = nil
        Task {
            do {
                switch style.mode {
                case .room:
                    let service = try session.roomService
                    let (removed, outbound) = try service.removeMember(
                        fid, from: conversation.targetId, as: session.liveFid,
                        pubkeys: { f in try session.knownPubkey(of: f) }
                    )
                    try session.roomConversations.sync(conversation.targetId)
                    try queue(outbound)
                    await MainActor.run {
                        note = removed
                            ? String(localized: "Removed, and the room's key rotated — that rotation is what makes removal mean anything. Everything said before it stays readable to them.")
                            : String(localized: "They were not a member.")
                    }
                case .team:
                    let txid = try await session.carveTeamDismissOnChain(
                        teamId: conversation.targetId, fids: [fid]
                    )
                    await MainActor.run {
                        note = String(localized: "Dismissal broadcast — tx \(txid.elidingMiddle(head: 8, tail: 8)). They still hold every key they were given, so reset the team's key as well.")
                    }
                case .square, .p2p:
                    break
                }
                await MainActor.run {
                    working = false
                    load()
                    onChanged()
                }
            } catch {
                await MainActor.run {
                    working = false
                    self.error = String(describing: error)
                }
            }
        }
    }

    /// Room control traffic is P2P, so it queues into each recipient's
    /// own thread — an invitation has to reach someone who is not in the
    /// room yet, and a removal someone who is no longer in it.
    private func queue(_ outbound: [ImMessage]) throws {
        for message in outbound {
            guard let to = message.targetId else { continue }
            try session.outbox.enqueue(message, in: Conversation.id(type: .p2p, targetId: to))
        }
        Task { _ = try? await session.courier.drainOutbox(as: session.liveFid) }
    }
}
