import SwiftUI
import Combine
import FCDomain
import FCUI

/// Who the meeting's people are: the app's ``ChatNameBook``, so a meeting
/// names people the way the chat does, and the session it resolves them in.
/// Called like a function for the name to draw.
@MainActor
struct MeetingNames {
    let book: ChatNameBook
    let session: ActiveSession?

    /// The CID where one is known; the FID, shortened, where not — with
    /// the user's Contacts label after it in parentheses.
    func callAsFunction(_ fid: String) -> String {
        let shown = book.cid(of: fid) ?? CallCenter.short(fid)
        guard let label = book.contactLabel(of: fid) else { return shown }
        return "\(shown) (\(label))"
    }

    /// Ask after these FIDs' CIDs; each row redraws as its answer lands.
    func resolve(_ fids: [String]) {
        guard let session else { return }
        book.resolve(fids, session: session)
    }

    /// Every name a member can be searched by besides their FID: the CID
    /// known now and what the address book holds.
    func searchKeys(_ fids: [String]) -> [String: [String]] {
        guard let session else { return [:] }
        return MemberSearch.contactKeys(fids, session: session)
    }
}

/// The meeting panel (VOICE_SPEC §10), over the main window: who is in it and
/// who is speaking, mute and hand, and the host's controls (§7.2). It says the
/// meeting is end-to-end encrypted and where it runs, and warns when audio
/// claimed to be from someone could not be verified (§5.1). All state lives in
/// ``MeetingCenter``; this only shows it.
struct MeetingView: View {
    let meetings: MeetingCenter
    let names: MeetingNames
    @State private var now = Date()
    @State private var confirmEnd = false
    @State private var confirmKick: MacMeetingSession.Participant?
    @State private var picking = false
    @State private var controlError: String?
    /// What was just copied, shown for a moment.
    @State private var copied: String?
    /// Where the chip was dragged to, from its corner.
    @State private var chipOffset: CGSize = .zero
    @GestureState private var chipDrag: CGSize = .zero
    private let clock = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    var body: some View {
        if meetings.visible, !meetings.isActive, let m = meetings.ringing {
            ringingPanel(m)
        } else if meetings.visible, meetings.minimized, meetings.isActive {
            let _ = meetings.revision // redraw when the session changes
            chip(meetings.session)
        } else if meetings.visible {
            let _ = meetings.revision // redraw when the session changes
            let s = meetings.session
            let people = s?.participants ?? []
            let speaking = s?.speaking ?? []
            let paused = s?.pausedSsrcs ?? []
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text(meetings.title.isEmpty ? String(localized: "Meeting") : meetings.title).font(.headline).lineLimit(1)
                    Spacer()
                    if meetings.isActive {
                        Button { meetings.minimized = true } label: {
                            Image(systemName: "minus.circle").font(.title3)
                        }
                        .buttonStyle(.plain)
                        .help("Minimize: the meeting goes on while you use the app")
                        .accessibilityLabel("Minimize")
                    }
                }
                Text(status(people.count)).foregroundStyle(.secondary)
                Label("End-to-end encrypted", systemImage: "lock.fill").font(.caption).foregroundStyle(.secondary)
                Text(CallText.realVoiceNotice).font(.caption).foregroundStyle(.secondary)
                if let host = meetings.relayHost {
                    Text("Relayed via \(host)").font(.caption).foregroundStyle(.secondary)
                }
                if let fid = s?.unverifiedFids.first {
                    CopyableText(String(localized: "Audio claimed to be from \(names(fid)) could not be verified and is silenced."))
                        .font(.caption).foregroundStyle(.red)
                }
                if !people.isEmpty {
                    Divider()
                    let removed = s?.removed ?? []
                    if meetings.isActive, s?.isHost == true, !others(people).isEmpty || !removed.isEmpty {
                        HStack {
                            if !removed.isEmpty {
                                // Removed people may not rejoin until the host allows them back (FAPI16 §4.6).
                                Menu("Removed (\(removed.count))") {
                                    ForEach(removed, id: \.self) { fid in
                                        Button("Allow \(names(fid)) back") { control("unban", fid) }
                                    }
                                }
                                .menuStyle(.button)
                                .fixedSize()
                                .help("People you removed. Allow one back and they can join again")
                                .task(id: removed) { names.resolve(removed) }
                            }
                            Spacer()
                            if !others(people).isEmpty {
                                // The host's mutes for everyone else at once (§7.2).
                                Menu("Everyone") { everyoneMenu(people) }
                                    .menuStyle(.button)
                                    .fixedSize()
                                    .help("Mute, lock, unlock or unmute everyone else")
                            }
                        }
                    }
                    ScrollView {
                        VStack(alignment: .leading, spacing: 4) {
                            ForEach(people) { p in row(p, host: s?.isHost == true, speaking: speaking, paused: paused) }
                        }
                    }
                    .frame(maxHeight: 260)
                    // Somebody joining is somebody to name.
                    .task(id: people.map(\.fid)) { names.resolve(people.map(\.fid)) }
                }
                if let controlError {
                    CopyableText(controlError).font(.caption).foregroundStyle(.red)
                }
                topUp(s)
                if let copied {
                    Text("Copied \(copied)").font(.caption).foregroundStyle(.secondary)
                        .lineLimit(1).truncationMode(.middle)
                }
                buttons(s)
            }
            .padding(16)
            .frame(width: 340, alignment: .leading)
            .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
            .shadow(radius: 8)
            .padding(16)
            .onReceive(clock) { now = $0 }
            // A meeting that ended while minimized shows why; the next one opens full.
            .onAppear { if !meetings.isActive { meetings.minimized = false } }
            .onChange(of: meetings.isActive) { _, live in if !live { meetings.minimized = false } }
            .confirmationDialog("End the meeting for everyone?", isPresented: $confirmEnd, titleVisibility: .visible) {
                Button("End for everyone", role: .destructive) { meetings.endForAll() }
                Button("Cancel", role: .cancel) {}
            }
            .confirmationDialog("Remove \(confirmKick.map { names($0.fid) } ?? "") from the meeting?",
                                isPresented: Binding(get: { confirmKick != nil }, set: { if !$0 { confirmKick = nil } }),
                                titleVisibility: .visible, presenting: confirmKick) { p in
                Button("Remove", role: .destructive) { control("kick", p.fid) }
                Button("Cancel", role: .cancel) { confirmKick = nil }
            }
            .sheet(isPresented: $picking) {
                MemberPickerSheet(title: String(localized: "Invite to the meeting"), members: meetings.invitable(), names: names,
                                  confirm: String(localized: "Invite")) { meetings.invite($0) }
            }
        }
    }

    /// Who started a ringing meeting: avatar, CID (or short FID), the FID
    /// under a CID — chosen by its owner, a CID proves nothing alone — and
    /// the Contacts label.
    private func host(_ fid: String) -> some View {
        let cid = names.book.cid(of: fid)
        return HStack(spacing: 12) {
            FidAvatarView(fid: fid, size: 48)
            VStack(alignment: .leading, spacing: 2) {
                Text(cid ?? CallCenter.short(fid)).font(.title3).bold()
                    .lineLimit(1).textSelection(.enabled)
                if cid != nil {
                    Text(CallCenter.short(fid)).font(.caption).foregroundStyle(.secondary)
                        .textSelection(.enabled).help(fid)
                }
                if let label = names.book.contactLabel(of: fid) {
                    Text(label).foregroundStyle(.secondary).lineLimit(1)
                        .help("Your label for this FID in Contacts")
                }
            }
        }
    }

    /// A new meeting ringing: who started what, and Join or Decline.
    private func ringingPanel(_ m: MeetingBoard.Meeting) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Incoming meeting").font(.headline)
            host(m.hostFid)
                .task(id: m.hostFid) { names.resolve([m.hostFid]) }
            Text(meetings.ringText(m, names: names.callAsFunction)).lineLimit(2)
            if m.invited {
                Text("Only invited members").font(.caption).foregroundStyle(.secondary)
            }
            Label("End-to-end encrypted", systemImage: "lock.fill").font(.caption).foregroundStyle(.secondary)
            Text(CallText.realVoiceNotice).font(.caption).foregroundStyle(.secondary)
            if let controlError {
                CopyableText(controlError).font(.caption).foregroundStyle(.red)
            }
            HStack {
                Button("Join") {
                    controlError = nil
                    Task { controlError = await meetings.answerRing() }
                }
                .buttonStyle(.borderedProminent).tint(.green)
                Button("Decline", role: .destructive) { meetings.declineRing() }
            }
        }
        .padding(16)
        .frame(width: 300, alignment: .leading)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
        .shadow(radius: 8)
        .padding(16)
    }

    /// The FID that created the meeting pays the relay (§7.5): a top-up when it says the balance is out.
    @ViewBuilder private func topUp(_ s: MacMeetingSession?) -> some View {
        if let session = meetings.active {
            if !meetings.isActive, let target = meetings.unpaidRelay {
                RelayTopUpButton(session: session, target: target)
            } else if meetings.isActive, let grace = s?.balanceLowGrace, let target = meetings.paidRelay {
                Text("Your balance on the call relay is out. It ends the meeting for everyone in about \(grace) seconds unless you top up.")
                    .font(.caption).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
                RelayTopUpButton(session: session, target: target)
            }
        }
    }

    private func status(_ count: Int) -> String {
        switch meetings.phase {
        case .connecting: return String(localized: "Connecting…")
        case .inMeeting:
            let since = meetings.session?.joinedAtMs ?? -1
            let clock = since > 0 ? CallText.formatDuration(Int64(now.timeIntervalSince1970 * 1000) - since) + " · " : ""
            return clock + (count == 1 ? String(localized: "1 participant") : "\(count) participants")
        case .ended, .idle: return meetings.endReason ?? ""
        }
    }

    private func row(_ p: MacMeetingSession.Participant, host: Bool, speaking: Set<UInt32>, paused: Set<UInt32>) -> some View {
        let talking = speaking.contains(p.ssrc)
        // The CID where one is known, and the FID under it, so two alike are told apart.
        let cid = names.book.cid(of: p.fid)
        return HStack(spacing: 10) {
            // One click on the avatar or the name opens what can be done with this person.
            Menu { personMenu(p, cid: cid, host: host) } label: {
                HStack(spacing: 10) {
                    // Ringed while their voice is heard.
                    FidAvatarView(fid: p.fid, size: 32)
                        .padding(3)
                        .overlay(Circle().stroke(talking ? Color.green : .clear, lineWidth: 2.5))
                    VStack(alignment: .leading, spacing: 1) {
                        HStack(spacing: 6) {
                            Text((cid ?? p.fid) + (p.me ? " (you)" : ""))
                                .fontWeight(talking ? .bold : .regular)
                                .lineLimit(1).truncationMode(.middle)
                            ContactLabelText(fid: p.fid, names: names.book)
                        }
                        if cid != nil {
                            Text(p.fid).font(.caption).foregroundStyle(.secondary)
                                .lineLimit(1).truncationMode(.middle)
                        }
                    }
                }
                .contentShape(Rectangle())
            }
            .menuStyle(.button)
            .buttonStyle(.plain)
            .menuIndicator(.hidden)
            .help(talking ? "Speaking. Click for actions" : "Click for actions")
            Spacer(minLength: 4)
            badges(p, paused: paused)
        }
        .contentShape(Rectangle())
        .contextMenu { personMenu(p, cid: cid, host: host) }
    }

    /// Copy who they are; for the host, its controls for them too (§7.2).
    @ViewBuilder private func personMenu(_ p: MacMeetingSession.Participant, cid: String?, host: Bool) -> some View {
        if let cid { Button("Copy CID") { copy(cid) } }
        Button("Copy FID") { copy(p.fid) }
        if host && !p.me {
            Divider()
            if p.mutedByHost == nil {
                Button("Mute") { control("mute", p.ssrc) }
                Button("Mute and lock") { control("lockMute", p.ssrc) }
            } else {
                if p.mutedByHost == "locked" {
                    // Still muted, but they may unmute themselves.
                    Button("Unlock") { control("mute", p.ssrc) }
                } else {
                    Button("Lock") { control("lockMute", p.ssrc) }
                }
                Button("Unmute") { control("unmute", p.ssrc) }
            }
            Button("Pin as speaker") { control("pin", p.ssrc) }
            Button("Unpin") { control("unpin", p.ssrc) }
            Button("Make host") { control("handoverHost", p.fid) }
            Divider()
            Button("Remove…", role: .destructive) { confirmKick = p }
        }
    }

    /// Everyone but my own devices.
    private func others(_ people: [MacMeetingSession.Participant]) -> [MacMeetingSession.Participant] {
        people.filter { !$0.me && $0.fid != meetings.myFid }
    }

    /// What the host can do to everyone else at once; each item only when it would change someone.
    @ViewBuilder private func everyoneMenu(_ people: [MacMeetingSession.Participant]) -> some View {
        let all = others(people)
        if all.contains(where: { $0.mutedByHost == nil }) {
            Button("Mute all") { muteAll(people) }
        }
        if all.contains(where: { $0.mutedByHost != "locked" }) {
            Button("Mute and lock all") { lockAll(people) }
        }
        if all.contains(where: { $0.mutedByHost == "locked" }) {
            // A plain mute over a locked one: still muted, but each may unmute themselves.
            Button("Unlock all") { for p in all where p.mutedByHost == "locked" { control("mute", p.ssrc) } }
        }
        if all.contains(where: { $0.mutedByHost != nil }) {
            Button("Unmute all") { for p in all where p.mutedByHost != nil { control("unmute", p.ssrc) } }
        }
    }

    /// Everyone but my own devices whom the host has not muted yet.
    private func unmutedOthers(_ people: [MacMeetingSession.Participant]) -> [MacMeetingSession.Participant] {
        people.filter { !$0.me && $0.fid != meetings.myFid && $0.mutedByHost == nil }
    }

    /// The host mutes everyone else at once, a plain mute each can lift for itself.
    private func muteAll(_ people: [MacMeetingSession.Participant]) {
        for p in unmutedOthers(people) { control("mute", p.ssrc) }
    }

    /// Everyone but my own devices whose mute is not locked yet: unmuted, or muted plainly.
    private func unlockedOthers(_ people: [MacMeetingSession.Participant]) -> [MacMeetingSession.Participant] {
        people.filter { !$0.me && $0.fid != meetings.myFid && $0.mutedByHost != "locked" }
    }

    /// The host mutes everyone else at once, locked: only the host lifts it (§7.2).
    private func lockAll(_ people: [MacMeetingSession.Participant]) {
        for p in unlockedOthers(people) { control("lockMute", p.ssrc) }
    }

    /// The meeting shrunk to a chip: how long it has run, whether anyone is
    /// speaking, my microphone. A click opens it again; it can be dragged aside.
    private func chip(_ s: MacMeetingSession?) -> some View {
        let talking = !(s?.speaking ?? []).isEmpty
        let muted = s?.isMuted ?? false
        let since = s?.joinedAtMs ?? -1
        let elapsed = meetings.phase == .inMeeting && since > 0
            ? CallText.formatDuration(Int64(now.timeIntervalSince1970 * 1000) - since)
            : String(localized: "Connecting…")
        return HStack(spacing: 10) {
            Button { meetings.minimized = false } label: {
                HStack(spacing: 6) {
                    Image(systemName: talking ? "waveform" : "person.3.fill")
                        .foregroundStyle(talking ? Color.green : .secondary)
                    Text(elapsed).monospacedDigit()
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help("Show the meeting")
            Button { meetings.setMuted(!muted) } label: {
                Image(systemName: muted ? "mic.slash.fill" : "mic.fill")
                    .foregroundStyle(muted ? Color.red : .primary)
            }
            .buttonStyle(.plain)
            .disabled(s?.mutedByHost == "locked") // a locked mute is the host's to lift (§7.2)
            .help(muted ? "Unmute" : "Mute")
            .accessibilityLabel(muted ? "Unmute" : "Mute")
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 9)
        .background(.regularMaterial, in: Capsule())
        .shadow(radius: 6)
        .offset(x: chipOffset.width + chipDrag.width, y: chipOffset.height + chipDrag.height)
        .gesture(
            DragGesture(minimumDistance: 6)
                .updating($chipDrag) { value, state, _ in state = value.translation }
                .onEnded { value in
                    chipOffset.width += value.translation.width
                    chipOffset.height += value.translation.height
                }
        )
        .padding(16)
        .onReceive(clock) { now = $0 }
    }

    /// What is so of one participant, as icons that say it on hover.
    @ViewBuilder private func badges(_ p: MacMeetingSession.Participant, paused: Set<UInt32>) -> some View {
        HStack(spacing: 4) {
            if p.hand { badge("hand.raised.fill", .orange, String(localized: "Hand raised")) }
            if p.host { badge("star.fill", .yellow, String(localized: "Host")) }
            if p.mutedByHost == "locked" {
                badge("mic.slash.fill", .red, String(localized: "Muted by host, locked"))
                badge("lock.fill", .red, String(localized: "Muted by host, locked"))
            } else if p.mutedByHost != nil {
                badge("mic.slash.fill", .red, String(localized: "Muted by host"))
            }
            if !p.verified {
                badge("exclamationmark.triangle.fill", .red, String(localized: "Not verified"))
            } else if paused.contains(p.ssrc) {
                badge("pause.circle.fill", .orange, String(localized: "Audio on hold: not yet verified"))
            }
        }
        .font(.caption)
    }

    private func badge(_ symbol: String, _ color: Color, _ meaning: String) -> some View {
        Image(systemName: symbol).foregroundStyle(color).help(meaning).accessibilityLabel(meaning)
    }

    private func copy(_ value: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(value, forType: .string)
        copied = value
        Task {
            try? await Task.sleep(for: .seconds(1.5))
            if copied == value { copied = nil }
        }
    }

    @ViewBuilder private func buttons(_ s: MacMeetingSession?) -> some View {
        let live = meetings.isActive
        HStack {
            if live {
                Toggle("Mute", isOn: Binding(get: { s?.isMuted ?? false }, set: { meetings.setMuted($0) }))
                    .toggleStyle(.button)
                    .disabled(s?.mutedByHost == "locked") // a locked mute is the host's to lift (§7.2)
                Toggle("✋", isOn: Binding(get: { s?.handRaised ?? false }, set: { meetings.setHand($0) }))
                    .toggleStyle(.button)
                    .help("Raise hand")
                if s?.isHost == true && meetings.meeting?.invited == true {
                    // Only chosen people hold its key: the host brings in more by inviting them (Decision 20).
                    Button("Invite…") { picking = true }
                }
                Spacer()
                if s?.isHost == true {
                    Button("End") { confirmEnd = true }.help("End the meeting for everyone")
                }
                Button("Leave", role: .destructive) { meetings.leave() }.buttonStyle(.borderedProminent).tint(.red)
            } else {
                Spacer()
                Button("Close") { meetings.close() }
            }
        }
    }

    private func control(_ action: String, _ target: Any) {
        controlError = nil
        meetings.control(action, target: target) { error in
            if let error { controlError = String(localized: "The relay refused: \(error)") }
        }
    }
}

/// Choose members of a Room or Team: whom to meet with, or whom to invite.
struct MemberPickerSheet: View {
    let title: String
    let members: [String]
    let names: MeetingNames
    let confirm: String
    let onPick: ([String]) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var chosen = Set<String>()
    /// Narrows the rows drawn; whoever is ticked stays chosen while hidden.
    @State private var query = ""
    /// What the address book knows of each member, read once on appear.
    @State private var contactKeys: [String: [String]] = [:]

    private var shown: [String] {
        MemberSearch.filter(members, by: query) { fid in
            [names.book.cid(of: fid)].compactMap { $0 } + (contactKeys[fid] ?? [])
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(title).font(.headline)
            if members.isEmpty {
                Text("There is no one else to choose.").foregroundStyle(.secondary)
            } else {
                if members.count >= MemberSearch.threshold {
                    HStack {
                        Text("\(chosen.count) of \(members.count) chosen")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Spacer()
                        SearchField(String(localized: "Search name, FID…"), text: $query, minWidth: 120, maxWidth: 180)
                    }
                }
                List(shown, id: \.self) { fid in
                    Toggle(isOn: Binding(get: { chosen.contains(fid) },
                                         set: { if $0 { chosen.insert(fid) } else { chosen.remove(fid) } })) {
                        Text(names(fid)).lineLimit(1)
                    }
                }
                .frame(minHeight: 200)
                .overlay {
                    if shown.isEmpty {
                        Label("No member matches “\(query)”", systemImage: "magnifyingglass")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }
                Button(confirm) {
                    onPick(members.filter(chosen.contains))
                    dismiss()
                }
                .keyboardShortcut(.defaultAction)
                .disabled(chosen.isEmpty)
            }
        }
        .padding(20)
        .frame(width: 380)
        .onAppear {
            // Their CIDs are on the way before anybody types one.
            names.resolve(members)
            contactKeys = names.searchKeys(members)
        }
    }
}
