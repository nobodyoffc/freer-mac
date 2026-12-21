import SwiftUI
import AppKit
import FCCore
import FCDomain
import FCUI

/// The app registry — the Mac port of Android's eight app activities
/// (`AppActivity`, `CreateAppActivity`, `UpdateAppActivity`,
/// `StopAppActivity`, `StoppedAppActivity`, `RecoverAppActivity`,
/// `CloseAppActivity`, `HiddenAppActivity`) plus `AppManager`, as one
/// pane.
///
/// An app record registers **something a person can install**: what it
/// is called, what kinds of thing it is, which code it is built from,
/// which services it talks to — and, above all, **where to download it
/// and what digest to check the download against**. It is the fourth
/// and last of the **Construct** records: a protocol is a
/// specification, a code record is an implementation of one, a service
/// is an implementation running at an address, and an app is one you
/// can put on your machine.
///
/// **The field that makes this pane different is ``AppRecord/downloads``**
/// — a build per platform, each with a link and a digest. It is the only
/// nested object list anywhere in the family, and **Android never
/// implemented it**: `CreateAppActivity` and `UpdateAppActivity` both
/// pass `null` where downloads go, and `AppActivity` does not display
/// them. So the rows here show a chip per platform where Android shows
/// nothing at all, and an update carved from here keeps the list that
/// an update carved from Android silently erases (**Android issue
/// C23**).
///
/// **Four tabs, two of them local.** Discover and Mine are chain
/// queries. Drafts are records composed here and never carved; Hidden is
/// a local decision to stop looking at rows that carry on existing.
/// Android gives Stopped and Hidden an activity each — 994 lines between
/// them — and both are this pane with one filter changed.
struct AppsView: View {
    @Environment(AppState.self) private var appState
    @Environment(\.inspectFid) private var inspectFid
    let session: ActiveSession

    private static let pageSize = 25

    private enum Tab: String, CaseIterable, Identifiable {
        /// Records by the contacts you follow, read from the chain when
        /// the pane opens and on Refresh — ``ConstructFollowingStore``.
        case following = "Following"
        case discover = "Discover"
        /// The records this identity chose to keep, in its own order —
        /// ``FavoritesStore``, local only.
        case favorites = "Favorites"
        case mine = "Mine"
        case drafts = "Drafts"
        case hidden = "Hidden"
        var id: String { rawValue }

        var isChainQuery: Bool { self == .discover || self == .mine }
    }

    /// Which lifecycle state the chain query asks for. Its own control
    /// rather than a tab, because it is orthogonal to *whose* records
    /// are being listed — Android has no equivalent at all: its list is
    /// hardwired to `active = true` and its `StoppedAppActivity` to the
    /// complement, so a closed app record is reachable from neither.
    private enum StateFilter: String, CaseIterable, Identifiable {
        case live = "Live"
        case stopped = "Stopped"
        case closed = "Closed"
        case all = "All states"
        var id: String { rawValue }

        var active: Bool? {
            switch self {
            case .live:    return true
            case .stopped: return false
            case .closed:  return nil
            case .all:     return nil
            }
        }

        var closed: Bool? {
            switch self {
            case .live:    return false
            case .stopped: return false
            case .closed:  return true
            case .all:     return nil
            }
        }

        /// Whether a row belongs on this filter — the same question the
        /// query asks, asked again locally. See ``belongingToFilter``.
        func admits(_ app: AppRecord) -> Bool {
            switch self {
            case .all:     return true
            case .closed:  return app.isClosed
            case .stopped: return app.isStopped
            case .live:    return !app.isClosed && app.active != false
            }
        }
    }

    @State private var tab: Tab = .following
    @State private var fav = FavoritesModel(kind: .app)
    @State private var follow = ConstructFollowingModel<AppRecord>(kind: .app)
    @State private var stateFilter: StateFilter = .live

    @State private var rows: [AppRecord] = []
    @State private var drafts: [AppRecord] = []
    @State private var hiddenRows: [AppRecord] = []
    @State private var hiddenIds: Set<String> = []
    @State private var total: Int64?
    @State private var cursor: [String]?
    @State private var hasMore = false

    @State private var loading = false
    @State private var loadingMore = false
    @State private var loadError: String?
    @State private var note: String?
    @State private var didAutoLoad = false
    /// Set when the last refresh failed and the rows came from the
    /// cached window instead.
    @State private var showingCache = false

    @State private var searchText = ""
    /// Non-nil while the rows on screen are a chain search's results.
    @State private var chainQuery: String?
    @State private var inField: AppService.Field?
    @State private var sortField: AppService.Field?
    @State private var ascending = false

    /// FID → CID for the owners on screen.
    @State private var names: [String: String] = [:]

    @State private var composing: AppComposeTarget?
    @State private var detail: AppRecord?
    /// The record whose remarks (FEIP22) are open in their own sheet.
    @State private var remarksTarget: AppRecord?
    @State private var closing: [AppRecord] = []
    @State private var pendingStop: [AppRecord] = []
    @State private var pendingRecover: [AppRecord] = []
    @State private var busyId: String?
    /// App id → its file download in progress, shown on its row.
    @State private var actionError: String?
    @State private var actionNote: String?
    /// Whether this view is on screen, so a result that comes after the
    /// user has left goes to the window's notices instead.
    @State private var presence = PanePresence()

    /// Ids ticked for a bulk stop / recover / close. Empty means
    /// selection mode is off — the three ops take a list of ids, so
    /// ticking several and paying one miner fee is the difference the
    /// mode exists for.
    @State private var selection: Set<String> = []
    @State private var selecting = false

    // MARK: - derived

    private var source: [AppRecord] {
        switch tab {
        case .drafts: return drafts
        case .hidden: return hiddenRows
        case .following: return follow.records
        case .favorites: return fav.records(as: AppRecord.self)
        default:      return rows.filter { !hiddenIds.contains($0.id) }
        }
    }

    private var filtered: [AppRecord] {
        let q = searchText.trimmingCharacters(in: .whitespaces)
        let rows = q.isEmpty ? source : source.filter { $0.matches(query: q) }
        return tab.isChainQuery ? rows : LocalSort.sorted(rows, by: sortField?.wire, ascending: ascending)
    }

    private var selected: [AppRecord] {
        source.filter { selection.contains($0.id) }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            PaneHeader(session: session)
            TabPanel {
                tabRow
            } controls: {
                toolbar
            } content: {
                if chainQuery != nil { chainSearchChip }
                statusLine
                banner

                if let err = loadError, source.isEmpty {
                    card {
                        CopyableLabel(String(localized: "Couldn't load the app registry"), systemImage: "exclamationmark.triangle")
                            .foregroundStyle(.red)
                        CopyableText(err, font: .callout).foregroundStyle(.red)
                        Text("Nothing is shown rather than the last list that loaded — a failed query has no answer, and rows left over from a different one would be read as this one's.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                } else if loading && source.isEmpty {
                    card {
                        HStack(spacing: 8) {
                            ProgressView().controlSize(.small)
                            Text("Loading app records…")
                                .font(.callout)
                                .foregroundStyle(.secondary)
                        }
                    }
                } else if source.isEmpty {
                    emptyCard
                } else if filtered.isEmpty {
                    noMatchCard
                } else {
                    list
                }

                Spacer(minLength: 0)
            }
        }
        .padding()
        .frame(minWidth: 680)
        .tracksPresence(presence)
        .onAppear {
            fav.load(session)
            follow.load(session)
            if tab == .following { Task { await follow.syncIfFirst(session) } }
            guard !didAutoLoad else { return }
            didAutoLoad = true
            loadLocal()
            Task { await refresh() }
        }
        .onChange(of: sortField) { _, _ in resort() }
        .onChange(of: ascending) { _, _ in resort() }
        .onChange(of: tab) { _, _ in
            selection = []
            selecting = false
            // Every tab starts empty and can only be filled by a fetch
            // made *for that tab*. Leaving the old rows up while the new
            // fetch is in flight is how a pane comes to show one query's
            // answer under another query's heading.
            clearRows()
            loadLocal()
            if tab.isChainQuery { Task { await refresh() } }
            if tab == .favorites { Task { await fav.refresh(session, as: AppRecord.self) } }
            if tab == .following { follow.load(session); Task { await follow.syncIfFirst(session) } }
        }
        .onChange(of: detail?.id) { _, id in
            // Opening a followed record reads it.
            if tab == .following { follow.markRead(session, id: id) }
        }
        .onChange(of: stateFilter) { _, _ in
            guard tab.isChainQuery else { return }
            clearRows()
            Task { await refresh() }
        }
        .sheet(item: $composing) { target in
            PublishAppSheet(session: session, target: target) { result in
                composing = nil
                loadLocal()
                switch result {
                case .published(let app):
                    actionError = nil
                    actionNote = String(localized: "Published — tx \(app.id.elidingMiddle(head: 8, tail: 8)). It shows as On-chain once a block confirms it.")
                    tab = .mine
                    Task { await refresh() }
                case .updated(let txid):
                    actionError = nil
                    actionNote = String(localized: "Update broadcast — tx \(txid.elidingMiddle(head: 8, tail: 8)). The record changes when a block confirms it.")
                    Task { await refresh() }
                case .draft:
                    actionError = nil
                    actionNote = String(localized: "Saved as a draft. Nothing is on the chain until you publish it.")
                    tab = .drafts
                case .cancelled:
                    break
                }
            }
        }
        .sheet(item: $detail) { app in
            AppDetailSheet(
                session: session,
                app: app,
                name: { names[$0] },
                onClose: { detail = nil }
            )
        }
        .sheet(item: $remarksTarget) { app in
            RemarksSheet(session: session, targetId: app.id, title: app.displayName,
                         name: { names[$0] }, onClose: { remarksTarget = nil })
        }
        .sheet(isPresented: Binding(
            get: { !closing.isEmpty },
            set: { if !$0 { closing = [] } }
        )) {
            CloseAppSheet(session: session, apps: closing) { txid in
                let ids = closing.map(\.id)
                closing = []
                if let txid {
                    selection = []
                    selecting = false
                    actionError = nil
                    actionNote = String(localized: "Close broadcast for \(String(ids.count)) app record\(ids.count == 1 ? "" : "s") — tx \(txid.elidingMiddle(head: 8, tail: 8)). Nothing reopens a closed record.")
                    Task { await refresh() }
                }
            }
        }
        .alert(
            pendingStop.count == 1
                ? "Stop “\(pendingStop[0].displayName.elidingMiddle(head: 20, tail: 8))”?"
                : "Stop \(pendingStop.count) app records?",
            isPresented: Binding(
                get: { !pendingStop.isEmpty },
                set: { if !$0 { pendingStop = [] } }
            )
        ) {
            Button("Cancel", role: .cancel) { pendingStop = [] }
            Button("Stop") {
                let targets = pendingStop
                pendingStop = []
                Task { await stop(targets) }
            }
        } message: {
            Text("Stopping takes a app record out of force without retiring it: the record stays on the chain, and Recover puts it back. One miner fee for the whole batch.")
        }
        .alert(
            pendingRecover.count == 1
                ? "Recover “\(pendingRecover[0].displayName.elidingMiddle(head: 20, tail: 8))”?"
                : "Recover \(pendingRecover.count) app records?",
            isPresented: Binding(
                get: { !pendingRecover.isEmpty },
                set: { if !$0 { pendingRecover = [] } }
            )
        ) {
            Button("Cancel", role: .cancel) { pendingRecover = [] }
            Button("Recover") {
                let targets = pendingRecover
                pendingRecover = []
                Task { await recover(targets) }
            }
        } message: {
            Text("Recovering puts a stopped app record back in force. One miner fee for the whole batch.")
        }
    }

    // MARK: - toolbar

    /// The tabs, on top of the panel; the selected one joins it.
    private var tabRow: some View {
        PanelTabs(selection: $tab, values: Tab.allCases) { Text(LocalizedStringKey($0.rawValue)) }
    }

    private var toolbar: some View {
        HStack(spacing: 12) {
            SearchField(String(localized: "Search name, description, type…"), text: $searchText, minWidth: 150)
                .onSubmit {
                    guard tab.isChainQuery else { return }
                    Task { await searchChain() }
                }
                .help(tab.isChainQuery
                      ? "Filters the rows loaded here. Return or Refresh searches the whole index."
                      : "Filters the rows listed here.")

            SortMenu(field: $sortField, ascending: $ascending, fields: AppService.Field.sortable,
                     label: { $0.label }, defaultLabel: tab == .favorites ? String(localized: "Your order") : tab == .following ? String(localized: "Unread first") : String(localized: "Height (default)"),
                     orderApplies: sortField != nil || tab.isChainQuery)

            if tab.isChainQuery {
                // The state picker rides in the toolbar rather than
                // inside the Chain menu, where it started. "Where are my
                // stopped records" had no answer you could see, and a
                // filter parked behind a button labelled Chain reads as
                // part of chain search rather than as the thing that
                // decides which rows are on screen. Stopped and Hidden
                // are each a whole activity in Android; here they are
                // this one control, so it has to be visible.
                Picker("", selection: $stateFilter) {
                    ForEach(StateFilter.allCases) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.menu)
                .labelsHidden()
                .fixedSize()
                .help("Live, stopped, closed or all — pick Stopped to find records to recover")

                Menu {
                    Picker("Search in", selection: $inField) {
                        Text("Any field").tag(AppService.Field?.none)
                        ForEach(AppService.Field.searchable) {
                            Text($0.label).tag(AppService.Field?.some($0))
                        }
                    }
                    Divider()
                    Button("Search chain") { Task { await searchChain() } }
                        .disabled(searchText.trimmingCharacters(in: .whitespaces).isEmpty)
                } label: {
                    Label("Chain", systemImage: "line.3.horizontal.decrease.circle")
                }
                .menuStyle(.borderlessButton)
                .fixedSize()
                .help("Filter by state, and take this text to the chain index with a field and sort of your choosing")

                Button {
                    Task { await reload() }
                } label: {
                    if loading {
                        ProgressView().controlSize(.small)
                    } else {
                        Label("Refresh", systemImage: "arrow.clockwise")
                    }
                }
                .disabled(loading)
                .help("Reload from the chain — with text in the search box, search the whole index for it")
            }

            if tab == .following {
                ConstructFollowingRefresh(model: follow, session: session)
            }

            if tab == .favorites {
                Button {
                    Task { await fav.refresh(session, as: AppRecord.self) }
                } label: {
                    if fav.refreshing {
                        ProgressView().controlSize(.small)
                    } else {
                        Label("Refresh", systemImage: "arrow.clockwise")
                    }
                }
                .disabled(fav.refreshing)
                .help("Read your favorites again from the chain")
            }

            if tab == .mine && session.canSign {
                Button(selecting ? "Done" : "Select") {
                    selecting.toggle()
                    if !selecting { selection = [] }
                }
                .help("Tick several records and stop, recover or close them in one carve — one miner fee for the batch")
            }

            Button {
                composing = .new
            } label: {
                Label("Publish", systemImage: "plus")
            }
            .buttonStyle(.borderedProminent)
            .disabled(!session.canSign)
            .help(session.canSign
                  ? "Register an app you publish"
                  : "Watch-only identity — no key to sign a carve with")
        }
    }

    private var chainSearchChip: some View {
        HStack(spacing: 6) {
            Image(systemName: "magnifyingglass.circle.fill").foregroundStyle(.blue)
            Text("Chain results for “\(chainQuery ?? "")”\(inField.map { " in \($0.label)" } ?? "")")
                .font(.caption)
            Button("Clear") {
                chainQuery = nil
                Task { await refresh() }
            }
            .buttonStyle(.link)
            .font(.caption)
        }
    }

    @ViewBuilder
    private var statusLine: some View {
        HStack(spacing: 10) {
            switch tab {
            case .following:
                ConstructFollowingStatusLine(model: follow) { follow.markAllRead(session) }
            case .favorites:
                FavoritesStatusLine(model: fav, filtering: !searchText.trimmingCharacters(in: .whitespaces).isEmpty)
            case .drafts:
                Text("\(drafts.count) draft\(drafts.count == 1 ? "" : "s") — nothing here is on the chain")
                    .font(.caption).foregroundStyle(.secondary)
            case .hidden:
                Text("\(hiddenRows.count) hidden — hiding is local, and none of these are stopped or closed by it")
                    .font(.caption).foregroundStyle(.secondary)
            default:
                Text("\(source.count) shown\(total.map { " of \($0)" } ?? "")")
                    .font(.caption).foregroundStyle(.secondary)
                countChip(stateFilter.rawValue, color: .secondary)
                if !selection.isEmpty {
                    countChip("\(selection.count) selected", color: .blue)
                    Button("Stop") { pendingStop = selected.filter { $0.canStop(as: session.liveFid) } }
                        .font(.caption)
                        .disabled(!selected.contains { $0.canStop(as: session.liveFid) })
                    Button("Recover") { pendingRecover = selected.filter { $0.canRecover(as: session.liveFid) } }
                        .font(.caption)
                        .disabled(!selected.contains { $0.canRecover(as: session.liveFid) })
                    Button("Close…", role: .destructive) {
                        closing = selected.filter { $0.canClose(as: session.liveFid) }
                    }
                    .font(.caption)
                    .disabled(!selected.contains { $0.canClose(as: session.liveFid) })
                }
                if showingCache {
                    countChip(String(localized: "offline — showing the cached window"), color: .orange)
                }
            }
            Spacer(minLength: 0)
        }
    }

    @ViewBuilder
    private var banner: some View {
        if let err = actionError {
            HStack(spacing: 6) {
                Image(systemName: "exclamationmark.triangle").foregroundStyle(.red)
                CopyableText(err, font: .caption).foregroundStyle(.red)
            }
        } else if let n = actionNote {
            HStack(spacing: 6) {
                Image(systemName: "checkmark.seal").foregroundStyle(.green)
                CopyableText(n, font: .caption).foregroundStyle(.green)
            }
        } else if let n = note {
            CopyableText(n, font: .caption).foregroundStyle(.secondary)
        }
    }

    // MARK: - list

    private var list: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 0) {
                ForEach(filtered) { app in
                    row(app)
                        .padding(.vertical, 10)
                        .padding(.horizontal, 16)
                        .favoriteReorder(fav, session: session, id: app.id,
                                         enabled: tab == .favorites && sortField == nil && searchText.trimmingCharacters(in: .whitespaces).isEmpty)
                    Divider()
                }
                if tab.isChainQuery {
                    footer
                        .padding(.vertical, 12)
                        .frame(maxWidth: .infinity)
                }
            }
            .background(Color(NSColor.controlBackgroundColor))
            .clipShape(RoundedRectangle(cornerRadius: 12))
        }
    }

    @ViewBuilder
    private var footer: some View {
        if loadingMore {
            ProgressView().controlSize(.small)
        } else if hasMore {
            Button("Load more") { Task { await loadMore() } }
                .disabled(loading)
        } else {
            Text("That's all of them")
                .font(.caption)
                .foregroundStyle(.tertiary)
        }
    }

    @ViewBuilder
    private func row(_ app: AppRecord) -> some View {
        HStack(alignment: .top, spacing: 12) {
            if selecting && tab == .mine {
                Toggle("", isOn: Binding(
                    get: { selection.contains(app.id) },
                    set: { on in
                        if on { selection.insert(app.id) } else { selection.remove(app.id) }
                    }
                ))
                .labelsHidden()
                .disabled(!app.canUpdate(as: session.liveFid))
                .help(app.canUpdate(as: session.liveFid)
                      ? "Include in the batch"
                      : "Only the owner can carve against a app record")
            }

            Button { inspectFid(app.owner ?? "") } label: {
                FidAvatarView(fid: app.owner ?? "", size: 40)
            }
            .buttonStyle(.plain)
            .help("Show this FID's details, standing and ratings")

            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Text(app.displayName)
                        .font(.body.bold())
                        .lineLimit(1)
                        .truncationMode(.middle)

                    ForEach(chips(for: app), id: \.0) { text, color in
                        chip(text, color: color)
                    }

                    Spacer(minLength: 8)

                    if let t = app.lastTime {
                        Text(Self.dateFormatter.string(from: Date(timeIntervalSince1970: TimeInterval(t))))
                            .font(.caption)
                            .foregroundStyle(.tertiary)
                    }
                }

                RecordIdLine(app.id, isDraft: app.onChain == false)

                if let desc = app.desc, !desc.isEmpty {
                    Text(desc)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }

                // The whole point of the record, and the thing Android
                // shows nowhere: which platforms this is built for, and
                // whether each build carries a digest you could check it
                // against. A link with no digest is worth flagging on the
                // row, not just in the detail sheet.
                if let downloads = app.downloads, !downloads.isEmpty {
                    HStack(spacing: 4) {
                        Image(systemName: "arrow.down.circle")
                            .font(.caption2)
                            .foregroundStyle(.tertiary)
                        ForEach(downloads) { d in
                            let verified = !(d.did ?? "").isEmpty
                            Text(d.os.flatMap { $0.isEmpty ? nil : $0 } ?? "build")
                                .font(.caption2.bold())
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .background(Capsule().fill(
                                    (verified ? Color.green : Color.orange).opacity(0.15)
                                ))
                                .foregroundStyle(verified ? Color.green : Color.orange)
                                .help(verified
                                      ? "\(d.link ?? "no link") — digest \(d.did ?? "")"
                                      : "\(d.link ?? "no link") — no digest, so nothing to check the download against")
                        }
                    }
                }

                HStack(spacing: 10) {
                    fidLine(String(localized: "Owner"), app.owner)
                    if let codes = app.codes, !codes.isEmpty {
                        Text("\(codes.count) code\(codes.count == 1 ? "" : "s")")
                            .font(.caption2)
                            .foregroundStyle(.indigo)
                    }
                    if let protocols = app.protocols, !protocols.isEmpty {
                        Text("\(protocols.count) protocol\(protocols.count == 1 ? "" : "s")")
                            .font(.caption2)
                            .foregroundStyle(.indigo)
                    }
                    if let waiters = app.waiters, !waiters.isEmpty {
                        Text("\(waiters.count) waiter\(waiters.count == 1 ? "" : "s")")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    if let cdd = app.tCdd, cdd > 0 {
                        Text("\(cdd) cdd")
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                    if let rate = app.tRate, rate > 0 {
                        Text(String(format: "★ %.1f", rate))
                            .font(.caption2)
                            .foregroundStyle(.orange)
                    }
                }

                actions(for: app)
            }
        }
        .contentShape(Rectangle())
        .onTapGesture {
            // A draft's tap opens the editor rather than a read-only
            // detail sheet: everything on a draft is still changeable,
            // so "look at it" and "work on it" are the same gesture.
            if app.onChain == false { composing = .draft(app) } else { detail = app }
        }
        .contextMenu {
            if app.onChain != false {
                FavoriteMenuItems(model: fav, session: session, id: app.id, record: app,
                                  ordering: tab == .favorites) { note in
                    actionError = nil
                    actionNote = note
                }
            }
            if app.onChain == false {
                Button("Edit draft") { composing = .draft(app) }
            }
            Button("Show details") { detail = app }
            if app.onChain != false && !app.id.isEmpty {
                Button("Remarks…") { remarksTarget = app }
            }
            Button("Copy app ID") { copyToPasteboard(app.id) }
            if let link = app.downloads?.compactMap(\.link).first {
                Button("Copy download link") { copyToPasteboard(link) }
            }
            if let owner = app.owner { Button("Copy owner FID") { copyToPasteboard(owner) } }
            if app.onChain != false {
                Divider()
                if hiddenIds.contains(app.id) {
                    Button("Unhide") { unhide(app) }
                } else {
                    Button("Hide from my lists") { hide(app) }
                }
            }
            if app.canClose(as: session.liveFid) && session.canSign {
                Divider()
                Button("Close…", role: .destructive) { closing = [app] }
            }
        }
    }

    @ViewBuilder
    private func actions(for app: AppRecord) -> some View {
        let busy = busyId == app.id
        HStack(spacing: 8) {
            // Right-aligned, as on Android: the icons sit at the card\'s end.
            Spacer(minLength: 0)
            if app.onChain != false {
                FavoriteToggle(model: fav, session: session, id: app.id, record: app) { note in
                    actionError = nil
                    actionNote = note
                }
            }
            if app.onChain == false {
                Button {
                    composing = .draft(app)
                } label: {
                    Label("Edit", systemImage: "pencil")
                }
                .controlSize(.regular)
                .disabled(busy)

                Button {
                    Task { await publishDraft(app) }
                } label: {
                    Label("Publish on chain", systemImage: "square.and.arrow.up")
                }
                .controlSize(.regular)
                .disabled(busy || !session.canSign)

                Button("Discard", role: .destructive) { discardDraft(app) }
                    .controlSize(.regular)
            } else if tab == .hidden {
                Button {
                    unhide(app)
                } label: {
                    Label("Unhide", systemImage: "eye")
                }
                .controlSize(.regular)
            } else if app.canUpdate(as: session.liveFid) && session.canSign {
                Button {
                    composing = .update(app)
                } label: {
                    Label("Update", systemImage: "pencil")
                }
                .controlSize(.regular)
                .disabled(busy)

                if app.canStop(as: session.liveFid) {
                    Button("Stop") { pendingStop = [app] }
                        .controlSize(.regular)
                        .disabled(busy)
                        .help("Out of force, reversibly — Recover puts it back")
                }
                if app.canRecover(as: session.liveFid) {
                    Button {
                        pendingRecover = [app]
                    } label: {
                        Label("Recover", systemImage: "arrow.uturn.backward")
                    }
                    .controlSize(.regular)
                    .buttonStyle(.borderedProminent)
                    .disabled(busy)
                }
                // Close is the third op an owner has, and until
                // now it lived only in the context menu — reachable
                // by right-click or by entering Select mode, which
                // is no way to find the one action that cannot be
                // undone. It sits last, and opens the sheet rather
                // than carving, so the click is still only a step
                // toward retiring the app record.
                if app.canClose(as: session.liveFid) {
                    Button("Close…", role: .destructive) { closing = [app] }
                        .controlSize(.regular)
                        .disabled(busy)
                        .help("Retire it for good — nothing reopens a closed app record")
                }
            }
            if app.onChain != false && tab != .hidden {
                downloadControl(for: app)
            }
            if busy { ProgressView().controlSize(.small) }
        }
        .padding(.top, 2)
        if let transfer = appState.transfers.transfer(Self.downloadKey(app.id)) {
            TransferProgressLine(progress: transfer.progress)
                .frame(maxWidth: 360)
        }
    }

    // MARK: - download

    /// The entries an App lists that can be fetched: a digest, or a web link.
    private func downloadSources(_ app: AppRecord) -> [AppRecord.Download] {
        (app.downloads ?? []).filter { d in
            Self.validDid(d.did) || Self.webLink(d.link) != nil
        }
    }

    /// One file: a button. Several: a menu naming each, as "macos · Freer-0.8.dmg".
    @ViewBuilder
    private func downloadControl(for app: AppRecord) -> some View {
        let sources = downloadSources(app)
        if !sources.isEmpty {
            let disabled = appState.transfers.isActive(Self.downloadKey(app.id))
            if sources.count == 1 {
                Button {
                    download(app, sources[0])
                } label: {
                    Label("Download", systemImage: "arrow.down.circle")
                }
                .controlSize(.regular)
                .disabled(disabled)
                .help(Self.label(sources[0]))
            } else {
                Menu {
                    ForEach(sources) { d in
                        Button(Self.label(d)) { download(app, d) }
                    }
                } label: {
                    Label("Download", systemImage: "arrow.down.circle")
                }
                .fixedSize()
                .controlSize(.regular)
                .disabled(disabled)
                .help("Download which file?")
            }
        }
    }

    private static func label(_ d: AppRecord.Download) -> String {
        let file = fileName(d.link) ?? Self.webLink(d.link)?.absoluteString ?? d.did ?? ""
        guard let os = d.os, !os.isEmpty else { return file }
        return "\(os) · \(file)"
    }

    /// The file name at the end of a link (…/v0.8/Freer-0.8.dmg → Freer-0.8.dmg), or nil.
    private static func fileName(_ link: String?) -> String? {
        guard let url = webLink(link) else { return nil }
        let name = url.lastPathComponent
        guard !name.isEmpty, name != "/", !name.hasPrefix("."), name.contains("."), !name.hasSuffix(".") else { return nil }
        return name
    }

    private static func webLink(_ link: String?) -> URL? {
        guard let text = link?.trimmingCharacters(in: .whitespacesAndNewlines),
              let url = URL(string: text),
              let scheme = url.scheme?.lowercased(), scheme == "https" || scheme == "http"
        else { return nil }
        return url
    }

    private static func validDid(_ did: String?) -> Bool {
        guard let did, did.count == 64 else { return false }
        return did.allSatisfy(\.isHexDigit)
    }

    /// Fetch one listed file — this Mac, our DISK by its did, then its
    /// link, hashed against the did — and offer to save it under its own
    /// name. A link with no did has nothing to check it against, so it
    /// opens in the browser instead.
    private func download(_ app: AppRecord, _ d: AppRecord.Download) {
        let route = appState.outcomeRoute(presence)
        guard Self.validDid(d.did), let did = d.did?.lowercased() else {
            if let url = Self.webLink(d.link) { NSWorkspace.shared.open(url) }
            return
        }
        let link = Self.webLink(d.link)
        let name = Self.fileName(d.link) ?? app.displayName
        let now = Hat.currentTimeMillis()
        let work = Hat(born: now, last: now, name: name, desc: "App \(app.id)",
                       types: ["application/octet-stream"], state: .active, id: did)
        actionError = nil
        let body = session.publishBody
        let transfers = appState.transfers
        // Kept by the transfer center: it goes on, and shows, while the
        // user is on another pane, and the button stays off until done.
        Task {
            do {
                let url = try await transfers.run(Self.downloadKey(app.id), name: name, direction: .download) { reporter in
                    try await body.fetchListed(
                        did: did, link: link, work: work,
                        onTotal: { reporter.begin(total: $0) }, progress: reporter.received
                    )
                }
                saveDownloaded(url, as: name, route: route)
            } catch {
                actionNote = nil
                report(route, error: String(localized: "Download failed: \(String(describing: error))"))
            }
        }
    }

    private static func downloadKey(_ appId: String) -> String { "apps.download:" + appId }

    /// The fetched copy is named by its DID; save it where and as the user says.
    /// `route` is the download's, taken when it began: by now the view
    /// may be gone.
    private func saveDownloaded(_ source: URL, as name: String, route: OutcomeRoute) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = name
        guard panel.runModal() == .OK, let target = panel.url else { return }
        do {
            try? FileManager.default.removeItem(at: target)
            try FileManager.default.copyItem(at: source, to: target)
            actionError = nil
            report(route, note: String(localized: "Saved to \(target.lastPathComponent)."))
            NSWorkspace.shared.activateFileViewerSelecting([target])
        } catch {
            report(route, error: String(localized: "Couldn't save: \(String(describing: error))"))
        }
    }

    /// Role, state and shape chips, in the order that answers "what is
    /// this to me" before "what state is it in".
    private func chips(for app: AppRecord) -> [(String, Color)] {
        var out: [(String, Color)] = []
        if tab == .following, let f = follow.followed(app.id),
           let c = ConstructFollowingTab.chip(f.change, unread: f.unread) {
            out.append(c)
        }
        if tab == .favorites && fav.isMissing(app.id) {
            out.append((String(localized: "Not found"), .orange))
        } else if tab != .favorites && fav.contains(app.id) {
            out.append((String(localized: "Favorite"), .yellow))
        }
        if app.owner == session.liveFid { out.append((String(localized: "Mine"), .blue)) }
        if app.waiters?.contains(session.liveFid) == true { out.append((String(localized: "Waiter"), .teal)) }

        switch app.state {
        case .closed:    out.append((String(localized: "Closed"), .red))
        case .stopped:   out.append((String(localized: "Stopped"), .orange))
        case .draft:     out.append((String(localized: "Draft"), .gray))
        case .broadcast: out.append((String(localized: "Broadcast"), .orange))
        case .live:      break
        }

        if let ver = app.ver, !ver.isEmpty { out.append(("v\(ver)", .indigo)) }
        // Types are short words and there are rarely more than three, so
        // they read as chips where a code id never could.
        for type in (app.types ?? []).prefix(3) where !type.isEmpty {
            out.append((type, .secondary))
        }
        return out
    }

    /// Thin wrapper over the shared ``FidLine`` so the pane keeps
    /// supplying its own resolved-name map. The line itself — the
    /// copy-on-click, the hover affordance, the way into the FID's
    /// details page — lives in one place now.
    private func fidLine(_ label: String, _ fid: String?) -> some View {
        FidLine(label, fid, name: fid.flatMap { names[$0] })
    }

    // MARK: - loading

    /// Drop everything that described the previous query.
    private func clearRows() {
        rows = []
        total = nil
        cursor = nil
        hasMore = false
        chainQuery = nil
        note = nil
        loadError = nil
        showingCache = false
    }

    /// Keep only the rows that belong under the current state filter,
    /// and say so when the server sent others.
    ///
    /// The state clauses go to the index on every query, but a filter the
    /// server silently drops is indistinguishable from one it applied —
    /// and the symptom is the worst kind: Live and Stopped showing
    /// byte-for-byte the same list, with nothing to say which is lying.
    /// So the filter's meaning is enforced here, where it is defined, and
    /// a mismatch is reported rather than hidden: it also means the list
    /// is paging through a mixed result and its Load more will thin out.
    private func belongingToFilter(_ apps: [AppRecord]) -> (kept: [AppRecord], dropped: Int) {
        guard stateFilter != .all else { return (apps, 0) }
        let kept = apps.filter { stateFilter.admits($0) }
        return (kept, apps.count - kept.count)
    }

    private func noteServerFilterMismatch(_ dropped: Int, of total: Int) {
        guard dropped > 0 else { return }
        note = String(localized: "The server returned \(String(dropped)) of \(String(total)) row\(total == 1 ? "" : "s") that don't match the \(stateFilter.rawValue.lowercased()) filter — it ignored the state clause, so this list is filtered here instead and Load more may return fewer rows than it fetches.")
    }

    private func loadLocal() {
        do {
            drafts = try session.apps.drafts()
            hiddenIds = try session.apps.hiddenIds()
            hiddenRows = try session.apps.hidden()
            // Seeding from the cache is a chain-tab affordance, and the
            // window is the registry list — offering it under Drafts or
            // Hidden would answer a question nobody asked.
            if rows.isEmpty, tab.isChainQuery {
                rows = belongingToFilter(try scopedWindow()).kept
                showingCache = !rows.isEmpty
            }
            loadError = nil
        } catch {
            loadError = String(describing: error)
        }
    }

    /// The cached window narrowed to the current tab. Mine is a filter on
    /// the same window, so going offline on it shows your records rather
    /// than everybody's.
    private func scopedWindow() throws -> [AppRecord] {
        let window = try session.apps.window()
        return tab == .mine ? window.filter { $0.owner == session.liveFid } : window
    }

    private var ownerScope: String? { tab == .mine ? session.liveFid : nil }

    /// A new sort reloads a chain tab; a local tab re-sorts as it draws.
    private func resort() {
        guard tab.isChainQuery else { return }
        Task { if chainQuery != nil { await searchChain() } else { await refresh() } }
    }

    private func refresh() async {
        guard tab.isChainQuery else { return }
        loading = true
        defer { loading = false }
        do {
            let page = try await session.appService.fetchApps(
                owner: ownerScope,
                active: stateFilter.active,
                closed: stateFilter.closed,
                sortField: sortField, ascending: ascending,
                size: Self.pageSize
            )
            let (kept, dropped) = belongingToFilter(page.apps)
            rows = kept
            // A server-side total counts what the server matched, which
            // is not what is on screen once its filter has been
            // second-guessed here.
            total = dropped > 0 ? nil : page.total
            cursor = page.last
            hasMore = page.apps.count >= Self.pageSize
            chainQuery = nil
            loadError = nil
            showingCache = false
            note = nil
            noteServerFilterMismatch(dropped, of: page.apps.count)
            // Only the unscoped, unsearched registry owns the cache.
            // Caching a Mine page would have it overwrite the registry
            // window with the small subset you happen to own, and the
            // next offline open would show four rows where the chain has
            // four hundred.
            if tab == .discover, stateFilter == .live {
                try? session.apps.saveWindow(kept)
            }
            await resolveNames(for: kept)
        } catch {
            // A failed query has no rows, so the pane shows none. Any
            // rows still on screen would be the *previous* query's, and
            // an error banner over a stale list reads as a list.
            clearRows()
            loadError = String(describing: error)
            loadLocalFallback()
        }
    }

    /// A failed refresh falls back to the cached window rather than
    /// blanking a pane that had content — and says which it is showing.
    private func loadLocalFallback() {
        guard rows.isEmpty, tab.isChainQuery else { return }
        if let cached = try? scopedWindow(), !cached.isEmpty {
            rows = belongingToFilter(cached).kept
            showingCache = !rows.isEmpty
        }
    }

    /// Refresh re-asks whatever question is on screen: text in the box
    /// goes to the whole index, a chain search already showing runs
    /// again, and only with neither is it the plain listing. A Refresh
    /// that ignored the box left a match beyond the first page reading
    /// as "nothing matches" until enough pages were loaded by hand.
    private func reload() async {
        let typed = searchText.trimmingCharacters(in: .whitespaces)
        if !typed.isEmpty {
            await searchChain(typed)
        } else if let q = chainQuery {
            await searchChain(q)
        } else {
            await refresh()
        }
    }

    private func searchChain(_ query: String? = nil) async {
        let q = (query ?? searchText).trimmingCharacters(in: .whitespaces)
        guard !q.isEmpty else { return }
        loading = true
        defer { loading = false }
        do {
            let page = try await session.appService.search(
                query: q,
                inField: inField,
                sortField: sortField,
                ascending: ascending,
                owner: ownerScope,
                active: stateFilter.active,
                closed: stateFilter.closed,
                size: Self.pageSize
            )
            let (kept, dropped) = belongingToFilter(page.apps)
            rows = kept
            total = dropped > 0 ? nil : page.total
            cursor = page.last
            hasMore = page.apps.count >= Self.pageSize
            chainQuery = q
            // The chip now describes what is on screen, so leaving the
            // text in the box would filter the results a second time.
            searchText = ""
            loadError = nil
            showingCache = false
            noteServerFilterMismatch(dropped, of: page.apps.count)
            await resolveNames(for: kept)
        } catch {
            clearRows()
            loadError = String(describing: error)
        }
    }

    private func loadMore() async {
        guard !loadingMore, let after = cursor else { return }
        loadingMore = true
        defer { loadingMore = false }
        do {
            let page: AppService.Page
            if let q = chainQuery {
                page = try await session.appService.search(
                    query: q, inField: inField, sortField: sortField,
                    ascending: ascending, owner: ownerScope,
                    active: stateFilter.active, closed: stateFilter.closed,
                    after: after, size: Self.pageSize
                )
            } else {
                page = try await session.appService.fetchApps(
                    owner: ownerScope,
                    active: stateFilter.active, closed: stateFilter.closed,
                    sortField: sortField, ascending: ascending, after: after, size: Self.pageSize
                )
            }
            let known = Set(rows.map(\.id))
            let fresh = belongingToFilter(page.apps).kept.filter { !known.contains($0.id) }
            rows.append(contentsOf: fresh)
            // Keep the cache in step with what is on screen. A refresh
            // resets it to the first page; pages loaded after that are
            // appended, so going offline mid-scroll keeps everything
            // already fetched.
            if tab == .discover, stateFilter == .live, chainQuery == nil {
                try? session.apps.saveWindow(rows)
            }
            cursor = page.last
            hasMore = page.apps.count >= Self.pageSize
            await resolveNames(for: page.apps)
        } catch {
            note = String(localized: "Couldn't load more: \(String(describing: error))")
        }
    }

    /// Contacts first (free), then one directory batch for the rest —
    /// the same two-step every other pane uses to put names on FIDs.
    private func resolveNames(for apps: [AppRecord]) async {
        var wanted = Set<String>()
        for c in apps {
            if let o = c.owner, !o.isEmpty, names[o] == nil { wanted.insert(o) }
        }
        guard !wanted.isEmpty else { return }
        for fid in wanted {
            if let contact = try? session.contacts.get(fid: fid),
               let label = contact.cid ?? contact.titles?.first, !label.isEmpty {
                names[fid] = label
                wanted.remove(fid)
            }
        }
        guard !wanted.isEmpty else { return }
        if let found = try? await session.directory.freerByIds(Array(wanted)) {
            for (fid, freer) in found {
                if let cid = freer.cid, !cid.isEmpty { names[fid] = cid }
            }
        }
    }

    // MARK: - actions

    /// A result of an action begun with `route`: in the banner while this
    /// view is on screen, else in the window's notices.
    private func report(_ route: OutcomeRoute, note: String? = nil, error: String? = nil, copy: String? = nil) {
        route.deliver(error ?? note ?? "", failure: error != nil, copy: copy) {
            actionError = error
            actionNote = note
        }
    }

    private func stop(_ targets: [AppRecord]) async {
        let route = appState.outcomeRoute(presence)
        let ids = targets.map(\.id)
        guard !ids.isEmpty else { return }
        busyId = ids.first
        defer { busyId = nil }
        actionError = nil
        actionNote = nil
        do {
            let txid = try await session.carveAppStopOnChain(aids: ids)
            selection = []
            selecting = false
            report(route, note: String(localized: "Stop broadcast for \(String(ids.count)) app record\(ids.count == 1 ? "" : "s") — tx \(txid.elidingMiddle(head: 8, tail: 8))."), copy: txid)
            await refresh()
        } catch {
            report(route, error: String(localized: "Couldn't stop: \(String(describing: error))"))
        }
    }

    private func recover(_ targets: [AppRecord]) async {
        let route = appState.outcomeRoute(presence)
        let ids = targets.map(\.id)
        guard !ids.isEmpty else { return }
        busyId = ids.first
        defer { busyId = nil }
        actionError = nil
        actionNote = nil
        do {
            let txid = try await session.carveAppRecoverOnChain(aids: ids)
            selection = []
            selecting = false
            report(route, note: String(localized: "Recover broadcast for \(String(ids.count)) app record\(ids.count == 1 ? "" : "s") — tx \(txid.elidingMiddle(head: 8, tail: 8))."), copy: txid)
            await refresh()
        } catch {
            report(route, error: String(localized: "Couldn't recover: \(String(describing: error))"))
        }
    }

    private func publishDraft(_ draft: AppRecord) async {
        let route = appState.outcomeRoute(presence)
        busyId = draft.id
        defer { busyId = nil }
        actionError = nil
        actionNote = nil
        do {
            let app = try await session.carveAppPublishOnChain(
                stdName: draft.stdName ?? "",
                localNames: draft.localNames,
                types: draft.types,
                desc: draft.desc,
                ver: draft.ver,
                home: draft.home,
                downloads: draft.downloads,
                waiters: draft.waiters,
                protocols: draft.protocols,
                codes: draft.codes,
                services: draft.services,
                draftId: draft.id
            )
            report(route, note: String(localized: "Published — tx \(app.id.elidingMiddle(head: 8, tail: 8)). It shows as On-chain once a block confirms it."), copy: app.id)
            loadLocal()
            tab = .mine
            await refresh()
        } catch {
            report(route, error: String(localized: "Couldn't publish: \(String(describing: error))"))
        }
    }

    private func discardDraft(_ draft: AppRecord) {
        _ = try? session.apps.removeDraft(id: draft.id)
        loadLocal()
    }

    private func hide(_ app: AppRecord) {
        try? session.apps.hide(ids: [app.id])
        loadLocal()
    }

    private func unhide(_ app: AppRecord) {
        try? session.apps.unhide(ids: [app.id])
        loadLocal()
    }

    // MARK: - small pieces

    private func chip(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.caption2.bold())
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(Capsule().fill(color.opacity(0.15)))
            .foregroundStyle(color)
    }

    private func countChip(_ text: String, color: Color = .secondary) -> some View {
        Text(text)
            .font(.caption.monospacedDigit())
            .foregroundStyle(color)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(Capsule().fill(color.opacity(0.15)))
    }

    private func card(@ViewBuilder _ content: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 8, content: content)
            .padding(20)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color(NSColor.controlBackgroundColor))
            .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    private var emptyCard: some View {
        card {
            switch tab {
            case .discover:
                Label("Nothing \(stateFilter.rawValue.lowercased()) in the app registry", systemImage: "app.badge")
                    .font(.headline)
                Text("An app record registers something a person can install: what it is called, what kind of thing it is, which code it is built from, and — the part that matters — where to download each platform build and what digest to check it against. The chain holds the claim and the digest, never the app itself.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            case .mine:
                // With a state filter on, "you have published
                // none" is the wrong sentence: you may own a
                // dozen and have stopped none of them. Say
                // which of the two empties this is, and name
                // the way out of the narrower one.
                if stateFilter == .all {
                    Label("You haven't published an app", systemImage: "doc.badge.plus")
                        .font(.headline)
                    Text("Publish registers an app under your FID. You stay its only owner: nobody else can update, stop or close it, and there is no op that transfers one.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                } else {
                    Label("None of your apps are \(stateFilter.rawValue.lowercased())", systemImage: "line.3.horizontal.decrease.circle")
                        .font(.headline)
                    Text("That is the state filter talking, not your whole list. Set it to All states to see everything you own.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
            case .following:
                ConstructFollowingEmptyContent(kind: .app)
            case .favorites:
                FavoritesEmptyContent()
            case .drafts:
                Label("No drafts", systemImage: "doc.text")
                    .font(.headline)
                Text("Publish an app and choose Save draft to keep it here without paying for a carve. A draft exists only on this Mac and stays editable; once published, changing it means an update carve that everyone can see.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            case .hidden:
                Label("Nothing hidden", systemImage: "eye")
                    .font(.headline)
                Text("Hiding an app stops it appearing in your lists on this Mac. It is not stopping and it is not closing: nothing is carved, the record carries on existing, and another device still shows it.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private var noMatchCard: some View {
        card {
            Label("No loaded row matches “\(searchText)”", systemImage: "magnifyingglass")
                .font(.headline)
            Text("This searched the \(source.count) row\(source.count == 1 ? "" : "s") loaded here.")
                .font(.callout)
                .foregroundStyle(.secondary)
            if tab.isChainQuery {
                Button {
                    Task { await searchChain() }
                } label: {
                    Label("Search the whole index", systemImage: "magnifyingglass.circle")
                }
                .disabled(loading)
            }
        }
    }

    private static let dateFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "yy-MM-dd HH:mm"
        return f
    }()

    private func copyToPasteboard(_ value: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(value, forType: .string)
    }
}
