import SwiftUI
import FCDomain
import FCUI

/// The CID and DOCK/DISK carve forms, each shown in two places: inline in
/// Settings › Identity, and as its own dialog from the getting-started
/// checklist. One view per carve, so both places share the preview, the
/// coin-age refusal and the pending record rather than drifting apart.

/// Rules every identity carve shares.
enum IdentityCarve {
    /// Why nothing can be carved yet, or nil when it can.
    ///
    /// **Carves wait for coin age.** Past ``FeipCdd/activationHeight`` a
    /// carve that destroys less than one coin day is ignored after it is
    /// paid for; the wallet refuses to build one, and the forms say so up
    /// front rather than letting the refusal arrive as a coin-selection error.
    @MainActor
    static func blocker(session: ActiveSession, info: LiveFidInfo?) -> String? {
        guard session.canSign else { return String(localized: "Watch-only identity: there is no key to sign a carve with.") }
        guard let info else { return nil }
        if (info.balance ?? 0) == 0 && (info.cd ?? 0) == 0 {
            return String(localized: "This FID holds no coins, and every carve costs a fee. Get your first FCH first.")
        }
        if case .coinDays(let have, let need, let days)? = Onboarding.coinDayWait(info) {
            let forecast = days.map { String(localized: ", about \(String($0)) day\($0 == 1 ? "" : "s") to go") } ?? ""
            return String(localized: "Your coins are still aging: \(String(have)) of \(String(need)) CD\(forecast). A carve before then would be ignored by the chain.")
        }
        return nil
    }

    /// Broadcast within the last day and not yet on the chain. An older one
    /// most likely failed, so it no longer holds the button.
    static func isWaiting(_ pending: PendingIdentityCarve?) -> Bool {
        guard let pending else { return false }
        return !pending.isOverdue(now: Date())
    }
}

struct CarveBlockerLabel: View {
    let text: String

    var body: some View {
        CopyableLabel(text, systemImage: "hourglass")
            .font(.callout)
            .foregroundStyle(.orange)
            .fixedSize(horizontal: false, vertical: true)
    }
}

/// What became of the last carve: an error, a broadcast still waiting for
/// a block, or one a day old that probably failed.
struct CarveOutcome: View {
    let error: String?
    let pending: PendingIdentityCarve?
    /// Names the record, as in "your CID shows here once…".
    let what: String

    var body: some View {
        if let error {
            CopyableText(error, font: .callout, color: .red)
                .fixedSize(horizontal: false, vertical: true)
        } else if let pending {
            let tx = pending.txid.elidingMiddle(head: 8, tail: 8)
            if pending.isOverdue(now: Date()) {
                CopyableText(
                    display: String(localized: "Carved a day ago and still not on the chain — tx \(tx) may have failed. Check it, then carve again."),
                    copy: pending.txid,
                    font: .caption
                )
                .foregroundStyle(.orange)
                .fixedSize(horizontal: false, vertical: true)
            } else {
                CopyableText(
                    display: String(localized: "Carved — tx \(tx). Waiting for the chain; \(what) shows here once a block confirms it."),
                    copy: pending.txid,
                    font: .caption
                )
                .foregroundStyle(.green)
                .fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

// MARK: - CID

/// **What you type is not quite what you get.** A CID carve names a name,
/// and the parser picks the suffix, so the form shows the CID the chain
/// would assign right now, checked against every FID that ever used it.
struct CidCarveForm: View {
    @Environment(AppState.self) private var appState
    let session: ActiveSession
    /// Called once the carve is broadcast.
    var onCarved: () -> Void = {}

    @State private var cidName = ""
    @State private var preview: CidFeip.Preview?
    /// The name ``preview`` was computed for, so a stale answer never
    /// enables Carve for what is typed now.
    @State private var previewedName = ""
    @State private var previewError: String?
    @State private var carvingCid = false
    @State private var cidError: String?
    /// A CID carve already broadcast. While it is fresh the Carve button
    /// stays off: the chain still shows no CID, and a second press would
    /// pay for the same name twice.
    @State private var pendingCid: PendingIdentityCarve?

    private var info: LiveFidInfo? { appState.knownLiveFidInfo }

    var body: some View {
        Group {
            cidRow
            CarveOutcome(error: cidError, pending: pendingCid, what: String(localized: "your CID"))
        }
        .onAppear(perform: loadPending)
        // A refresh is what clears a carve that has landed.
        .onChange(of: info) { _, _ in loadPending() }
        .task(id: cidName) { await runPreview() }
    }

    private var trimmedName: String {
        cidName.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var cidRow: some View {
        LabeledField("CID", hint: cidHint.text, hintIsError: cidHint.isError) {
            HStack(spacing: 8) {
                TextField("", text: $cidName, prompt: Text(currentCid ?? String(localized: "Alice")))
                    .fieldInputStyle()
                    .frame(maxWidth: 240)
                    .onSubmit { Task { await carveCid() } }
                if let current = currentCid, cidName.isEmpty {
                    Text("Now: \(current)")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                Button {
                    Task { await carveCid() }
                } label: {
                    if carvingCid { ProgressView().controlSize(.small) } else { Text("Carve") }
                }
                .disabled(!canCarveCid)
                Spacer(minLength: 0)
            }
        }
    }

    private var currentCid: String? {
        guard let cid = info?.cid?.trimmingCharacters(in: .whitespaces), !cid.isEmpty else { return nil }
        return cid
    }

    private var cidHint: (text: String?, isError: Bool) {
        let name = trimmedName
        guard !name.isEmpty else {
            return (String(localized: "Any name without spaces, @, # or /. A FID can hold four CIDs over its life."), false)
        }
        guard CidFeip.isGoodName(name) else {
            return (String(localized: "No spaces, @, # or / — the chain ignores a name with any of them."), true)
        }
        if let previewError { return (String(localized: "Couldn't check the name: \(previewError)"), true) }
        guard previewedName == name, let preview else { return (String(localized: "Checking…"), false) }
        switch preview {
        case .new(let cid):
            return cid == currentCid ? (String(localized: "That's already your CID."), false) : (String(localized: "You'll be \(cid)."), false)
        case .reactivate(let cid):
            return cid == currentCid
                ? (String(localized: "That's already your CID."), false)
                : (String(localized: "You used \(cid) before; carving makes it current again."), false)
        case .limitReached(let cid):
            let used = (info?.usedCids ?? []).joined(separator: ", ")
            return (String(localized: "\(cid) would be a fifth CID, and the chain allows four. Reuse one of yours: \(used)."), true)
        case .unavailable:
            return (String(localized: "Every CID this name could become is taken."), true)
        }
    }

    private var canCarveCid: Bool {
        guard IdentityCarve.blocker(session: session, info: info) == nil,
              !carvingCid, !IdentityCarve.isWaiting(pendingCid) else { return false }
        guard previewedName == trimmedName else { return false }
        switch preview {
        case .new(let cid)?, .reactivate(let cid)?: return cid != currentCid
        default: return false
        }
    }

    private func runPreview() async {
        let name = trimmedName
        previewError = nil
        guard CidFeip.isGoodName(name) else {
            preview = nil
            previewedName = ""
            return
        }
        // Typing is not asking: wait for a pause before querying the chain.
        try? await Task.sleep(nanoseconds: 400_000_000)
        guard !Task.isCancelled else { return }
        do {
            let result = try await session.previewCid(name: name)
            guard !Task.isCancelled, name == trimmedName else { return }
            preview = result
            previewedName = name
        } catch {
            guard !Task.isCancelled else { return }
            previewError = String(describing: error)
        }
    }

    private func carveCid() async {
        guard canCarveCid else { return }
        carvingCid = true
        cidError = nil
        defer { carvingCid = false }
        do {
            try await session.carveCidOnChain(name: trimmedName)
            cidName = ""
            loadPending()
            await appState.refreshLiveFidInfo()
            onCarved()
        } catch {
            cidError = String(describing: error)
        }
    }

    private func loadPending() {
        pendingCid = try? session.pendingIdentityCarves.get(fid: session.liveFid, kind: .cid)
    }
}

// MARK: - DOCK, DISK and CALL

/// All three are chosen with the service picker and carved as one FEIP9
/// register, laid over the map the chain holds now, because register
/// replaces the whole map. CALL is opt-in (FIMP5 §6.1): without it this
/// FID cannot be called, and unticking an existing one removes it.
struct HomeCarveForm: View {
    @Environment(AppState.self) private var appState
    let session: ActiveSession
    /// Called once the carve is broadcast.
    var onCarved: () -> Void = {}
    /// Set by Settings › Servers: this device's BASE, shown above the
    /// on-chain BASE, and each server's balance under its row — Android's
    /// Servers page. Nil in the getting-started dialog: just the fields.
    var deviceBase: AnyView? = nil

    @State private var base = ""
    @State private var dock = ""
    @State private var disk = ""
    /// Private unless the chain already shows the entry public — where
    /// you read the chain and keep your files is yours to announce.
    @State private var baseSealed = true
    @State private var diskSealed = true
    @State private var call = ""
    @State private var takeCalls = false
    @State private var loadedHome = false
    @State private var pickingBase = false
    @State private var pickingDock = false
    @State private var pickingDisk = false
    @State private var pickingCall = false
    @State private var carvingHome = false
    @State private var homeError: String?
    @State private var pendingHome: PendingIdentityCarve?
    /// The SID filled in from the server this app is connected to, so the
    /// hint can say where an unasked-for value came from.
    @State private var suggestedSid: String?

    private var info: LiveFidInfo? { appState.knownLiveFidInfo }

    var body: some View {
        if deviceBase != nil {
            serverSections
        } else {
            hooks(Group {
                serviceRow("BASE", value: $base, kind: "BASE", sealed: $baseSealed) { pickingBase = true }
                serviceRow("DOCK", value: $dock, kind: "DOCK") { pickingDock = true }
                serviceRow("DISK", value: $disk, kind: "DISK", sealed: $diskSealed) { pickingDisk = true }
                callRow("CALL")
                carveRow
            })
        }
    }

    /// Settings › Servers: one Section per server, as Android's Servers
    /// page gives each its own area — BASE first, being one of them. The
    /// state hooks go on the first Section only: on a Group they would run
    /// once per child.
    @ViewBuilder
    private var serverSections: some View {
        hooks(Section {
            Text("This device").font(.subheadline.bold())
            deviceBase
            ServerBalanceLine(session: session, label: String(localized: "Chain server (BASE)"), sid: nil,
                              isBase: true, component: ServiceName.base)
            Text("On chain (all your devices)").font(.subheadline.bold())
            serviceRow(String(localized: "On chain"), value: $base, kind: "BASE", sealed: $baseSealed) { pickingBase = true }
        } header: {
            Text("Chain server (BASE)")
        } footer: {
            note("The server you read the chain through. This device's choice takes effect at once and is free; the one on chain is used by every device of yours once it is carved.")
        })
        Section {
            serviceRow(String(localized: "On chain"), value: $dock, kind: "DOCK") { pickingDock = true }
            balanceLine("DOCK", label: String(localized: "Message server (DOCK)"), component: ServiceName.dock)
        } header: {
            Text("Message server (DOCK)")
        } footer: {
            note("Holds messages to you while you're offline. Without one on chain, nobody can reach you.")
        }
        Section {
            serviceRow(String(localized: "On chain"), value: $disk, kind: "DISK", sealed: $diskSealed) { pickingDisk = true }
            balanceLine("DISK", label: String(localized: "File server (DISK)"), component: ServiceName.disk)
        } header: {
            Text("File server (DISK)")
        } footer: {
            note("Keeps your files and the bodies of what you publish.")
        }
        Section {
            callRow(String(localized: "On chain"))
            if takeCalls {
                balanceLine("CALL", label: String(localized: "Voice server (CALL)"), component: ServiceName.call)
            }
        } header: {
            Text("Voice server (CALL)")
        } footer: {
            note("Calls to you run on this relay, and callers pay it. Without one nobody can call you.")
        }
        Section {
            if let blocker = IdentityCarve.blocker(session: session, info: info) {
                CarveBlockerLabel(text: blocker)
            }
            carveRow
        } footer: {
            note("Saving to chain costs a small fee; the change shows here once a block confirms it. Each server bills your main FID by the KB; nothing is paid without your approval.")
        }
    }

    private func note(_ text: LocalizedStringKey) -> some View {
        Text(text).font(.caption).foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
    }

    /// "Save to chain", with what it will change and that it costs a fee —
    /// "carve home" meant nothing to a newcomer. Disabled, and saying so,
    /// when only this device's choice changed: that needs no saving.
    @ViewBuilder
    private var carveRow: some View {
        let waiting = IdentityCarve.isWaiting(pendingHome)
        let changes = changedServers
        if !waiting {
            Text(changes.isEmpty
                 ? String(localized: "No changes to the on-chain servers")
                 : String(localized: "Will update: \(changes.joined(separator: String(localized: ", "))) · small fee"))
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        HStack(spacing: 12) {
            Button {
                Task { await carveHome() }
            } label: {
                if carvingHome {
                    ProgressView().controlSize(.small)
                } else if waiting {
                    Text("Waiting for confirmation…")
                } else {
                    Text("Save to chain")
                }
            }
            .disabled(!canCarveHome)
            Spacer()
        }
        CarveOutcome(error: homeError, pending: pendingHome, what: String(localized: "your home"))
    }

    /// Loading, refreshing and the pickers — attached once.
    private func hooks<Content: View>(_ content: Content) -> some View {
        content
        .onAppear {
            loadHome()
            loadPending()
        }
        .onChange(of: info?.home) { _, _ in
            loadedHome = false
            loadHome()
        }
        .onChange(of: info) { _, _ in loadPending() }
        .task(id: loadedHome) { await suggestConnectedServer() }
        .sheet(isPresented: $pickingBase) {
            ServicePickerSheet(
                session: session,
                component: ServiceName.base,
                title: String(localized: "Choose your BASE"),
                subtitle: String(localized: "The server you read the chain through. Once it is carved, every device of yours connects here — and if it is down, falls back to the server set in Settings."),
                initialQuery: base
            ) { service in
                base = service.sid
                pickingBase = false
            } onCancel: {
                pickingBase = false
            }
        }
        .sheet(isPresented: $pickingDock) {
            ServicePickerSheet(
                session: session,
                component: ServiceName.dock,
                title: String(localized: "Choose your DOCK"),
                subtitle: String(localized: "Messages to you wait here while you're offline. Its service id is what gets carved, so the server can move without anyone losing you."),
                initialQuery: dock
            ) { service in
                dock = service.sid
                pickingDock = false
            } onCancel: {
                pickingDock = false
            }
        }
        .sheet(isPresented: $pickingDisk) {
            ServicePickerSheet(
                session: session,
                component: ServiceName.disk,
                title: String(localized: "Choose your DISK"),
                subtitle: String(localized: "Your files and the bodies of what you publish are kept here."),
                initialQuery: disk
            ) { service in
                disk = service.sid
                pickingDisk = false
            } onCancel: {
                pickingDisk = false
            }
        }
        .sheet(isPresented: $pickingCall) {
            ServicePickerSheet(
                session: session,
                component: ServiceName.call,
                title: String(localized: "Choose your CALL service"),
                subtitle: String(localized: "Calls to you run on this relay, and callers pay it. It is also where your meetings run when the chat has no CALL service of its own."),
                initialQuery: call
            ) { service in
                call = service.sid
                takeCalls = true
                pickingCall = false
            } onCancel: {
                pickingCall = false
            }
        }
    
    }

    /// Being callable is a choice: off unless the home already has a CALL
    /// service, and unticking an existing one removes it.
    private func callRow(_ label: String) -> some View {
        LabeledField(label, hint: callHint) {
            HStack(spacing: 8) {
                Toggle("Take calls", isOn: $takeCalls)
                TextField("", text: $call, prompt: Text("Service id or URL"))
                    .font(.system(.body, design: .monospaced))
                    .fieldInputStyle()
                    .disabled(!takeCalls)
                Button("Choose…") { pickingCall = true }
            }
        }
    }

    private var callHint: String {
        if storedValue("CALL") != nil {
            return takeCalls
                ? String(localized: "Callers reach you through this relay and pay it per minute.")
                : String(localized: "Carving removes your CALL service: nobody can call you, and your meetings need a chat that has one.")
        }
        return String(localized: "Not on the chain yet. Without a CALL service nobody can call you, and your meetings need a chat that has one.")
    }

    private func serviceRow(
        _ label: String, value: Binding<String>, kind: String,
        sealed: Binding<Bool>? = nil, choose: @escaping () -> Void
    ) -> some View {
        LabeledField(label, hint: hint(kind, value: value.wrappedValue, sealed: sealed?.wrappedValue)) {
            HStack(spacing: 8) {
                TextField("", text: value, prompt: Text(storedUnreadable(kind) ? "Private — sealed to another key" : "Service id or URL"))
                    .font(.system(.body, design: .monospaced))
                    .fieldInputStyle()
                Button("Choose…", action: choose)
                if let sealed {
                    // An address cannot be sealed: Android's reader expects
                    // the 32 bytes of a service id.
                    let sealable = value.wrappedValue.isEmpty
                        || HomeServiceResolver.extractSid(value.wrappedValue) != nil
                    Toggle(isOn: sealable ? sealed : .constant(false)) {
                        Label("Private", systemImage: "lock")
                    }
                    .toggleStyle(.checkbox)
                    .disabled(!sealable)
                    .help(sealable
                          ? "Seal it to your own pubkey, so only you can read it"
                          : "Only a service id can be kept private")
                }
            }
        }
    }

    /// The privacy line for a sealable row, after whatever the row's
    /// state says.
    private func hint(_ kind: String, value: String, sealed: Bool?) -> String? {
        let base = stateHint(kind, value: value)
        guard let sealed else { return base }
        let privacy = sealed && (value.isEmpty || HomeServiceResolver.extractSid(value) != nil)
            ? String(localized: "Private: sealed to your pubkey, so only you can read it.")
            : String(localized: "Public: anyone can read it.")
        return base.map { "\($0) \(privacy)" } ?? privacy
    }

    private func stateHint(_ kind: String, value: String) -> String? {
        // Only the main FID's BASE moves the connection: it is the main's
        // prikey that opens the session.
        if kind == "BASE", session.liveFid != session.mainFid {
            return String(localized: "Only your main FID's BASE chooses the server this Mac connects to.")
        }
        guard storedValue(kind) == nil else { return nil }
        if let suggestedSid, value == suggestedSid {
            return String(localized: "Not on the chain yet. Filled in with the server this app is connected to.")
        }
        return String(localized: "Not on the chain yet.")
    }

    /// A newcomer rarely knows a DOCK or DISK by name, but the server this
    /// app already talks to is one they evidently trust. When its service
    /// record offers both, its SID goes into whichever box the chain has
    /// nothing for and the user has not typed in. A record offering only
    /// one is left out: carving half a home to the same server would be a
    /// guess about the other half. The BASE box gets it too when the record
    /// offers BASE — it is the server already being read through.
    private func suggestConnectedServer() async {
        guard loadedHome, storedValue("DOCK") == nil || storedValue("DISK") == nil,
              let url = appState.baseConnection?.service,
              let service = try? await session.directory.service(
                  at: url, offering: [ServiceName.dock, ServiceName.disk]
              ),
              !Task.isCancelled
        else { return }
        let sid = service.sid
        suggestedSid = sid
        if storedValue("DOCK") == nil, dock.isEmpty { dock = sid }
        if storedValue("DISK") == nil, disk.isEmpty { disk = sid }
        if storedValue("BASE") == nil, base.isEmpty, service.offers(ServiceName.base) { base = sid }
    }

    /// The value the chain holds for `kind`, under the key this app writes
    /// or, failing that, any key another client wrote for it.
    private func storedValue(_ kind: String) -> String? {
        guard let home = info?.home else { return nil }
        let exact: String
        switch kind {
        case "BASE": exact = ServiceName.base
        case "DOCK": exact = ServiceName.dock
        case "DISK": exact = ServiceName.disk
        default:     exact = ServiceName.call
        }
        let value = home[exact] ?? home.first { $0.key.uppercased().hasPrefix(kind) }?.value
        guard let value, !value.trimmingCharacters(in: .whitespaces).isEmpty else { return nil }
        return value
    }

    /// The balance at the server the chain names for `kind` — the one that
    /// bills you, not what is typed in the box. Only the main FID's
    /// servers bill the main FID.
    @ViewBuilder
    private func balanceLine(_ kind: String, label: String, component: String) -> some View {
        if session.liveFid == session.mainFid,
           let sid = HomeServiceResolver.extractSid(HomePrivacy.open(storedValue(kind), prikey: prikey)) {
            ServerBalanceLine(session: session, label: label, sid: sid, isBase: false, component: component)
                .id(sid)
        }
    }

    /// The live FID's prikey, which opens its own sealed entries. Nil for a
    /// watch-only identity, which cannot carve either.
    private var prikey: Data? { try? session.livePrikey() }

    /// A sealed entry this FID cannot open: shown empty, and left alone
    /// unless the user types over it.
    private func storedUnreadable(_ kind: String) -> Bool {
        let stored = storedValue(kind)
        return HomePrivacy.isSealed(stored) && HomePrivacy.open(stored, prikey: prikey) == nil
    }

    /// What a field shows for a stored entry: the service id, opened if
    /// it was sealed.
    private func displayed(_ kind: String) -> String {
        HomeServiceResolver.displayValue(HomePrivacy.open(storedValue(kind), prikey: prikey))
    }

    private var canCarveHome: Bool {
        guard IdentityCarve.blocker(session: session, info: info) == nil,
              !carvingHome, info != nil, !IdentityCarve.isWaiting(pendingHome) else { return false }
        return HomeFeip.wouldChange(
            over: info?.home, base: entry(base, sealed: baseSealed), dock: dock,
            disk: entry(disk, sealed: diskSealed),
            call: callEdit.call, removeCall: callEdit.remove, prikey: prikey
        )
    }

    /// The servers the save would change, each tried alone over what the
    /// chain holds.
    private var changedServers: [String] {
        guard info != nil else { return [] }
        let home = info?.home
        let edit = callEdit
        var out: [String] = []
        if HomeFeip.wouldChange(over: home, base: entry(base, sealed: baseSealed), dock: nil, disk: nil, prikey: prikey) {
            out.append(String(localized: "Chain server (BASE)"))
        }
        if HomeFeip.wouldChange(over: home, base: nil, dock: dock, disk: nil, prikey: prikey) {
            out.append(String(localized: "Message server (DOCK)"))
        }
        if HomeFeip.wouldChange(over: home, base: nil, dock: nil, disk: entry(disk, sealed: diskSealed), prikey: prikey) {
            out.append(String(localized: "File server (DISK)"))
        }
        if HomeFeip.wouldChange(over: home, base: nil, dock: nil, disk: nil,
                                call: edit.call, removeCall: edit.remove, prikey: prikey) {
            out.append(String(localized: "Voice server (CALL)"))
        }
        return out
    }

    /// A sealable field as the carve means it. An address is always
    /// public, whatever the box says, since it cannot be sealed.
    private func entry(_ value: String, sealed: Bool) -> HomeEntry? {
        guard !value.trimmingCharacters(in: .whitespaces).isEmpty else { return nil }
        return HomeEntry(value, sealed: sealed && HomeServiceResolver.extractSid(value) != nil)
    }

    /// The CALL part of the carve: a value to set, or the stored one to remove.
    private var callEdit: (call: String?, remove: Bool) {
        takeCalls ? (call, false) : (nil, storedValue("CALL") != nil)
    }

    private func loadHome() {
        guard !loadedHome, info != nil else { return }
        loadedHome = true
        base = displayed("BASE")
        dock = HomeServiceResolver.displayValue(storedValue("DOCK"))
        disk = displayed("DISK")
        // What the chain already shows decides the box; nothing there
        // leaves it private.
        if storedValue("BASE") != nil { baseSealed = HomePrivacy.isSealed(storedValue("BASE")) }
        if storedValue("DISK") != nil { diskSealed = HomePrivacy.isSealed(storedValue("DISK")) }
        call = HomeServiceResolver.displayValue(storedValue("CALL"))
        takeCalls = storedValue("CALL") != nil
    }

    private func carveHome() async {
        guard canCarveHome else { return }
        carvingHome = true
        homeError = nil
        defer { carvingHome = false }
        do {
            let edit = callEdit
            try await session.carveHomeOnChain(
                base: entry(base, sealed: baseSealed), dock: dock,
                disk: entry(disk, sealed: diskSealed), call: edit.call, removeCall: edit.remove
            )
            loadPending()
            await appState.refreshLiveFidInfo()
            onCarved()
        } catch {
            homeError = String(describing: error)
        }
    }

    private func loadPending() {
        pendingHome = try? session.pendingIdentityCarves.get(fid: session.liveFid, kind: .home)
    }
}

// MARK: - the checklist's dialogs

/// One carve form in a dialog of its own, for the getting-started
/// checklist. It closes when the carve is broadcast; the checklist step
/// takes over from there, showing the txid until a block confirms it.
struct IdentityCarveSheet: View {
    enum Kind: String, Identifiable {
        case cid, home
        var id: String { rawValue }
    }

    @Environment(AppState.self) private var appState
    let session: ActiveSession
    let kind: Kind
    let onCarved: () -> Void
    let onCancel: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 12) {
                Image(systemName: kind == .cid ? "person.text.rectangle" : "server.rack")
                    .font(.title2)
                    .foregroundStyle(Color.accentColor)
                Text(kind == .cid ? "Register a CID" : "Set your DOCK and DISK")
                    .font(.title2).bold()
                Spacer()
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)

            Form {
                Section {
                    if let blocker = IdentityCarve.blocker(session: session, info: appState.knownLiveFidInfo) {
                        CarveBlockerLabel(text: blocker)
                    }
                    switch kind {
                    case .cid: CidCarveForm(session: session, onCarved: onCarved)
                    case .home: HomeCarveForm(session: session, onCarved: onCarved)
                    }
                } footer: {
                    Text(explanation)
                        .font(.caption)
                }
            }
            .formStyle(.grouped)

            Divider()
            HStack {
                Text("A carve fee is paid from this FID, and the tx is confirmed separately.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer()
                Button("Close", role: .cancel) { onCancel() }
                    .keyboardShortcut(.cancelAction)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
        }
        .frame(minWidth: 540, minHeight: kind == .cid ? 320 : 400)
    }

    private var explanation: String {
        switch kind {
        case .cid:
            return String(localized: "Your CID is the name people find you by; the last characters of your FID are added to keep it unique, and registering one puts your pubkey on the chain.")
        case .home:
            return String(localized: "Your DOCK holds messages while you're offline and your DISK keeps your files — until both are on the chain, nobody has anywhere to reach you.")
        }
    }
}
