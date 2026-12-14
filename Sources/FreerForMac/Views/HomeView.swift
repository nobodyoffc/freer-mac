import SwiftUI
import FCCore
import FCDomain
import FCUI



/// The unlocked landing screen. Sidebar-driven `NavigationSplitView`:
/// the sidebar selects a ``WalletPane``, the detail pane swaps based
/// on it. The window's top-right toolbar holds QR, the person menu
/// (live-FID avatar → identity-role popover, Android's `personView`),
/// and Lock-vault as icon buttons (so the detail content is free to
/// use its own column space).
/// Which multisig group the co-sign sheet is open for. A wrapper
/// rather than a bare `String?` so `.sheet(item:)` can key on it.
private struct SigningGroup: Identifiable {
    let fid: String
    var id: String { fid }
}

struct HomeView: View {
    @Environment(AppState.self) private var appState

    @State private var showQrTool = false
    @State private var showPersonMenu = false
    @State private var showAddWatched = false
    @State private var showSetMaster = false
    @State private var showAddServants = false
    @State private var showCreateMultisig = false
    @State private var showAddMultisig = false
    @State private var showBackupPrikey = false
    /// The backup sheet asked for the master carve. Two sheets hang off this
    /// same view, so the second is opened from the first's `onDismiss` —
    /// asking for it while the backup sheet is still on screen drops it.
    @State private var setMasterAfterBackup = false
    /// The group a co-sign sheet is open for. Identifiable-by-value so
    /// the sheet is rebuilt when the group changes.
    @State private var signingGroup: SigningGroup?
    /// Items on the Todo page, for its sidebar badge.
    @State private var todoCount = 0
    /// One-line result of the last person-menu action, shown as a
    /// banner. The popover that started it is gone by the time the
    /// answer arrives, so it has nowhere else to land.
    @State private var identityNote: String?

    var body: some View {
        if let session = appState.activeSession {
            content(for: session)
        } else {
            // Defensive: shouldn't happen — the router only shows
            // this view when activeSession is non-nil.
            VStack {
                Text("No active session.")
                Button("Back to vault") { appState.lockAll() }
            }
            .padding()
        }
    }

    @ViewBuilder
    private func content(for session: ActiveSession) -> some View {
        NavigationSplitView {
            sidebar(for: session)
                .navigationSplitViewColumnWidth(min: 200, ideal: 240, max: 320)
        } detail: {
            detail(for: session)
                // Rebuild the pane when the live FID switches so it
                // refreshes for the new identity (onAppear re-runs) —
                // the Mac analogue of Android's post-switch
                // `refreshCidInfoAsync`.
                .id(appState.liveFid)
                .toolbar { toolbar(for: session) }
                // Freeverse time (FVEP4 `Y.D.H.M`) beside the window's
                // "Freer", as Android prints it beside its own title. It
                // is the best height from the live FID's `freerByIds`
                // reply, so it ticks whenever the FID bar refreshes.
                .navigationSubtitle(freeverseTime)
                // On the detail column, not the split view: across the
                // whole window the banner covered the sidebar's last
                // rows (Settings).
                .safeAreaInset(edge: .bottom) {
                    VStack(spacing: 0) {
                        // What finished after its pane was left.
                        OutcomeNoticesView(center: appState.outcomes) { appState.selectedPane = $0 }
                        identityNoteBanner
                    }
                }
        }
        .background { NoTitlebarSeparator() }
        // The Todo badge: on arrival and per identity, after a background
        // collect files something, and on leaving a pane — answering in
        // Chat or a sheet is what takes a row away.
        .task(id: appState.liveFid) {
            reloadTodoCount(session)
            appState.reloadFollowingUnread()
            appState.reloadChatUnread()
        }
        .onChange(of: appState.inboxRevision) { _, _ in
            reloadTodoCount(session)
            appState.reloadChatUnread()
        }
        .onChange(of: appState.selectedPane) { _, _ in reloadTodoCount(session) }
        .sheet(isPresented: $showQrTool) {
            QrToolSheet { showQrTool = false }
        }
        .sheet(isPresented: $showAddWatched) {
            AddWatchedFidSheet(session: session) { _ in
                showAddWatched = false
            } onCancel: {
                showAddWatched = false
            }
        }
        .sheet(isPresented: $showSetMaster) {
            SetMasterSheet(session: session) { txid in
                showSetMaster = false
                appState.bumpIdentityRevision()
                Task { await appState.refreshLiveFidInfo() }
                identityNote = String(localized: "Master carve broadcast — \(txid.elidingMiddle(head: 8, tail: 8)). It takes effect when the block confirms.")
            } onCancel: {
                showSetMaster = false
            }
        }
        .sheet(isPresented: $showCreateMultisig) {
            CreateMultisigSheet(session: session) { info in
                showCreateMultisig = false
                appState.bumpIdentityRevision()
                identityNote = String(localized: "Created \(info.fid.elidingMiddle(head: 8, tail: 8)). Give every member its redeem script — without it the group's coins cannot be moved.")
            } onCancel: {
                showCreateMultisig = false
            }
        }
        .sheet(isPresented: $showAddMultisig) {
            AddMultisigSheet(session: session) { count in
                showAddMultisig = false
                appState.bumpIdentityRevision()
                identityNote = count == 1
                    ? String(localized: "Added 1 multisig group.")
                    : String(localized: "Added \(String(count)) multisig groups.")
            } onCancel: {
                showAddMultisig = false
            }
        }
        .sheet(item: $signingGroup) { target in
            SignMultisigTxSheet(session: session, groupFid: target.fid) { txid in
                signingGroup = nil
                identityNote = String(localized: "Broadcast \(txid.elidingMiddle(head: 8, tail: 8)).")
            } onCancel: {
                signingGroup = nil
            }
        }
        .sheet(isPresented: $showAddServants) {
            AddServantsSheet(session: session) { count in
                showAddServants = false
                appState.bumpIdentityRevision()
                identityNote = count == 1
                    ? String(localized: "Added 1 servant.")
                    : String(localized: "Added \(String(count)) servants.")
            } onCancel: {
                showAddServants = false
            }
        }
        .onChange(of: appState.setMasterRequested) { _, requested in
            if requested {
                showSetMaster = true
                appState.consumeSetMasterRequest()
            }
        }
        .onChange(of: appState.backupPrikeyRequested) { _, requested in
            if requested {
                showBackupPrikey = true
                appState.consumeBackupPrikeyRequest()
            }
        }
        .sheet(isPresented: $showBackupPrikey, onDismiss: {
            if setMasterAfterBackup {
                setMasterAfterBackup = false
                appState.openSetMaster()
            }
        }) {
            BackupPrikeySheet(session: session) {
                showBackupPrikey = false
                appState.markPrikeyBackedUp()
                identityNote = String(localized: "Backup recorded. The reminder stops — the copy itself is yours to keep safe.")
            } onLater: {
                showBackupPrikey = false
            } onSetMaster: {
                // Nothing is recorded as backed up: the master is only a
                // backup once the chain confirms the carve, and the checklist
                // reads that from the record itself.
                setMasterAfterBackup = true
                showBackupPrikey = false
            }
        }
        // One details page for every FID a pane draws. The panes and
        // the FID bar reach it through `@Environment(\.inspectFid)`;
        // sheets that show FIDs of their own install their own host,
        // because a sheet cannot present a second sheet from here.
        .fidDetailsHost(session: session)
    }

    private func reloadTodoCount(_ session: ActiveSession) {
        // Our CID, so a group's `@` of it counts before Chat is opened.
        appState.chatNames.resolve([session.liveFid], session: session)
        let now = TodoItem.count(in: session, myCid: appState.chatNames.cid(of: session.liveFid))
        if now != todoCount { todoCount = now }
    }

    @ViewBuilder
    private var identityNoteBanner: some View {
        if let identityNote {
            HStack(spacing: 8) {
                Image(systemName: "info.circle")
                CopyableText(identityNote, font: .callout)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer()
                Button {
                    self.identityNote = nil
                } label: {
                    Image(systemName: "xmark.circle.fill")
                }
                .buttonStyle(.plain)
                .foregroundStyle(.secondary)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
            .background(.regularMaterial)
        }
    }

    /// Driven entirely by ``WalletPane/allCases``, so a new pane shows
    /// up here the moment it is added to the enum. Listing cases by
    /// hand here once meant a whole pane shipped unreachable.
    ///
    /// **Panes the live identity cannot use are dimmed, not removed.**
    /// A sidebar that reflows when you switch identity reads as a bug —
    /// the entries you were using a second ago are simply gone, with
    /// nothing saying why. Greying them with a lock and a tooltip says
    /// the same thing and keeps the shape of the app still. It also
    /// matches how the rest of this app refuses: ``PersonMenuView``
    /// dims its rows rather than dropping them, and every action button
    /// pairs `.disabled` with a `.help` that names the reason.
    private func sidebar(for session: ActiveSession) -> some View {
        @Bindable var state = appState
        // A servant's prikey fetched from the chain makes the same identity
        // able to sign; nothing about `session` is observable, the revision is.
        _ = appState.identityRevision
        let canSign = session.canSign
        return List(selection: $state.selectedPane) {
            ForEach(WalletPane.Group.allCases) { group in
                Section(group.title) {
                    ForEach(WalletPane.panes(in: group)) { pane in
                        let closed = pane.needsKey && !canSign
                        Label {
                            Text(pane.title)
                        } icon: {
                            // The lock replaces the pane's own glyph
                            // rather than sitting beside it: at sidebar
                            // size two icons in a row is mush, and the
                            // one fact worth reading here is that the
                            // pane is shut.
                            if closed {
                                Image(systemName: "lock")
                            } else if let mode = pane.chatMode {
                                ChatModeIcon(mode: mode)
                            } else {
                                Image(systemName: pane.systemImage)
                            }
                        }
                        // Todo carries a count because its whole content
                        // is "this many want you"; the four chat panes
                        // carry their unread messages, and the Publish
                        // five their Following tab's unread records.
                        .badge(closed ? 0 : badgeCount(for: pane))
                        .tag(pane)
                        .disabled(closed)
                        .foregroundStyle(closed ? AnyShapeStyle(.tertiary) : AnyShapeStyle(.primary))
                        .help(closed ? (pane.closedReason ?? "") : "")
                    }
                }
            }
        }
        .listStyle(.sidebar)
    }

    private func badgeCount(for pane: WalletPane) -> Int {
        if pane == .todo { return todoCount }
        if let mode = pane.chatMode { return appState.chatUnread[mode] ?? 0 }
        guard let kind = pane.followedKind else { return 0 }
        return appState.followingUnread[kind] ?? 0
    }

    /// The four chat panes share **one** ``ChatView``, outside the
    /// switch: a `switch` arm is a view identity of its own, so four arms
    /// would tear the view down on every Talk → Room click and take the
    /// unsent drafts and the still-queued bubbles with it. Here the view
    /// survives and only its `mode` changes — what the tab row it
    /// replaces used to do.
    @ViewBuilder
    private func detail(for session: ActiveSession) -> some View {
        if let mode = appState.selectedPane.chatMode {
            ChatView(session: session, mode: mode)
        } else {
            nonChatDetail(for: session)
        }
    }

    @ViewBuilder
    private func nonChatDetail(for session: ActiveSession) -> some View {
        switch appState.selectedPane {
        case .overview:
            OverviewView(session: session)
        case .send:
            SendView(session: session)
        case .cash:
            CashView(session: session)
        case .transactions:
            TransactionsView(session: session)
        case .proofs:
            ProofsView(session: session)
        case .tokens:
            TokensView(session: session)
        case .contacts:
            ContactsView(session: session)
        case .todo:
            TodoView(session: session) { count in
                if count != todoCount { todoCount = count }
            }
        case .talk, .square, .room, .team:
            // Drawn by ``detail(for:)``, never reached.
            EmptyView()
        case .mail:
            MailView(session: session)
        case .news:
            NewsView(session: session)
        case .helpBeginners:
            FirstFchBoardView(session: session)
        case .files:
            FilesView(session: session)
        case .secrets:
            SecretsView(session: session)
        case .publishText:
            PublishTextView(session: session)
        case .publishStatement:
            PublishStatementView(session: session)
        case .publishImage:
            PublishMediaView(session: session, kind: .image)
        case .publishSound:
            PublishMediaView(session: session, kind: .sound)
        case .publishVideo:
            PublishMediaView(session: session, kind: .video)
        case .protocols:
            ProtocolsView(session: session)
        case .services:
            ServicesView(session: session)
        case .codes:
            CodesView(session: session)
        case .apps:
            AppsView(session: session)
        case .crypto:
            ToolsView(session: session)
        case .convert:
            ConvertView(session: session)
        case .ssh:
            TerminalPaneView(session: session)
        case .releaseSync:
            ReleaseSyncPaneView(session: session)
        case .logs:
            SystemMessagesView(session: session)
        case .settings:
            SettingsView(session: session)
        }
    }

    /// The chain's best height as a Freeverse date, or empty until the
    /// server has answered with one.
    private var freeverseTime: String {
        guard let height = appState.liveFidInfo?.bestHeight,
              let date = try? FcDate(height: height) else { return "" }
        return date.text
    }

    @ToolbarContentBuilder
    private func toolbar(for session: ActiveSession) -> some ToolbarContent {
        ToolbarItemGroup(placement: .primaryAction) {
            // The QR workbench — scan (camera / images) or make QR
            // codes from anywhere, without leaving the current pane.
            Button {
                showQrTool = true
            } label: {
                Image(systemName: "qrcode")
            }
            .keyboardShortcut("k", modifiers: [.command])
            .help("QR — scan or make QR codes (⌘K)")

            // The person menu — who am I living as, and every
            // identity role I can switch to (Android's `personView`).
            // Also hosts Quit-Main-FID, so no separate
            // switch-identity button.
            Button {
                showPersonMenu = true
            } label: {
                FidAvatarView(fid: session.liveFid, size: 22)
            }
            .help("Identity — switch the live FID (main / master / watched / …)")
            .popover(isPresented: $showPersonMenu, arrowEdge: .bottom) {
                PersonMenuView(session: session) {
                    showAddWatched = true
                } onSetMaster: {
                    showSetMaster = true
                } onAddServants: {
                    showAddServants = true
                } onCreateMultisig: {
                    showCreateMultisig = true
                } onAddMultisig: {
                    showAddMultisig = true
                } onSignMultisig: { fid in
                    signingGroup = SigningGroup(fid: fid)
                } onClose: {
                    showPersonMenu = false
                }
            }

            // Full lock — symkey wiped, back to PasswordView.
            Button {
                appState.lockAll()
            } label: {
                Image(systemName: "lock.fill")
            }
            .keyboardShortcut("l", modifiers: [.command])
            .help("Lock vault (⌘L)")
        }
    }
}

/// Scrolled, the sidebar drew a black rule across the title bar, through the
/// window buttons: the window's title bar separator. The window does without
/// it, which is public API. Set again on every update, because SwiftUI may
/// reset the window's chrome when the toolbar changes.
private struct NoTitlebarSeparator: NSViewRepresentable {
    func makeNSView(context: Context) -> NSView { WindowHook() }

    func updateNSView(_ nsView: NSView, context: Context) {
        DispatchQueue.main.async { nsView.window?.titlebarSeparatorStyle = .none }
    }

    private final class WindowHook: NSView {
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            window?.titlebarSeparatorStyle = .none
        }
    }
}
