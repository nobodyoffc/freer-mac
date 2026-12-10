import SwiftUI
import AppKit
import FCCore
import FCDomain
import FCUI

/// Formal statements — FEIP8, and the one Publish record that is
/// finished the moment it is made.
///
/// **Everything the other five panes do, this one does not.** There is
/// no edition, because there is no update. No Deleted tab, because
/// there is no delete. No rating, no remarks, no `did`: the text is in
/// the transaction, so there is nothing to fetch and nothing anyone can
/// take down. What is left is three tabs — yours, everyone's, and the
/// drafts that are the only mutable form a statement ever has.
///
/// The composer is where this record's weight is carried, not here:
/// see ``ComposeStatementSheet`` and FEIP8's `confirm` phrase.
struct PublishStatementView: View {
    @Environment(\.inspectFid) private var inspectFid
    @Environment(AppState.self) private var appState
    let session: ActiveSession

    private static let pageSize = 25

    private enum Tab: String, CaseIterable, Identifiable {
        /// Statements by contacts with See statement on — read from
        /// ``FollowingStore``, filled by ``FollowingSync``.
        case following = "Following"
        case mine = "Mine"
        case discover = "Discover"
        case drafts = "Drafts"
        var id: String { rawValue }

        var isMine: Bool { self == .mine }
        /// Whether the rows come from this Mac rather than a chain query.
        var isLocal: Bool { self == .drafts || self == .following }
    }

    @State private var tab: Tab = .following
    @State private var rows: [Statement] = []
    @State private var drafts: [Statement] = []
    @State private var followed: [Followed<Statement>] = []
    @State private var total: Int64?
    @State private var cursor: [String]?
    @State private var hasMore = false

    @State private var loading = false
    @State private var loadingMore = false
    @State private var loadError: String?
    @State private var didAutoLoad = false
    @State private var showingCache = false

    @State private var searchText = ""
    @State private var chainQuery: String?
    @State private var inField: PublishService.Field?
    @State private var sortField: PublishService.Field?
    @State private var ascending = false

    @State private var names: [String: String] = [:]

    @State private var showComposer = false
    @State private var editingDraft: Statement?
    @State private var reading: Statement?
    @State private var actionError: String?
    @State private var actionNote: String?

    // MARK: - derived

    private var source: [Statement] {
        switch tab {
        case .drafts: return drafts
        case .following: return followed.map(\.record)
        default: return rows
        }
    }

    private var unreadIds: Set<String> { Set(followed.filter(\.unread).map(\.id)) }

    private var filtered: [Statement] {
        let q = searchText.trimmingCharacters(in: .whitespaces)
        let rows = q.isEmpty ? source : source.filter { $0.matches(query: q) }
        return !tab.isLocal ? rows : LocalSort.sorted(rows, by: sortField?.name, ascending: ascending)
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
                        CopyableLabel(String(localized: "Couldn't load"), systemImage: "exclamationmark.triangle")
                            .foregroundStyle(.red)
                        CopyableText(err, font: .callout).foregroundStyle(.red)
                    }
                } else if loading && source.isEmpty {
                    card {
                        HStack(spacing: 8) {
                            ProgressView().controlSize(.small)
                            Text("Loading \(tab.rawValue.lowercased())…")
                                .font(.callout).foregroundStyle(.secondary)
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
        .frame(minWidth: 640)
        .onAppear {
            guard !didAutoLoad else { return }
            didAutoLoad = true
            loadLocal()
            // Following is the first tab: what the people you follow
            // published is what this pane opens on.
            loadFollowing()
        }
        .onChange(of: appState.followingRevision) { _, _ in loadFollowing() }
        .onChange(of: sortField) { _, _ in resort() }
        .onChange(of: ascending) { _, _ in resort() }
        .onChange(of: tab) { _, _ in
            clearRows()
            switch tab {
            case .drafts: loadLocal()
            case .following: loadFollowing()
            default: Task { await refresh() }
            }
        }
        .sheet(isPresented: $showComposer) {
            ComposeStatementSheet(session: session) { result in
                showComposer = false
                loadLocal()
                handle(result)
            }
        }
        .sheet(item: $editingDraft) { draft in
            ComposeStatementSheet(session: session, editing: draft) { result in
                editingDraft = nil
                loadLocal()
                handle(result)
            }
        }
        .sheet(item: $reading) { statement in
            StatementReaderSheet(
                session: session,
                statement: statement,
                name: { names[$0] },
                onClose: { reading = nil }
            )
        }
    }

    private func handle(_ result: ComposeStatementSheet.Result) {
        switch result {
        case .carved(let statement):
            actionError = nil
            actionNote = String(localized: "Carved — tx \(statement.id.elidingMiddle(head: 8, tail: 8)). It is on the chain for good; nothing can change or remove it.")
            tab = .mine
            Task { await refresh() }
        case .draft:
            actionError = nil
            actionNote = String(localized: "Saved as a draft. Nothing is on the chain yet, and a draft is the only form you can still change.")
            tab = .drafts
        case .cancelled:
            break
        }
    }

    // MARK: - toolbar

    /// The tabs, on top of the panel; the selected one joins it.
    private var tabRow: some View {
        PanelTabs(selection: $tab, values: Tab.allCases) { Text(LocalizedStringKey($0.rawValue)) }
    }

    private var toolbar: some View {
        HStack(spacing: 12) {
            SearchField(String(localized: "Search title, content, FID…"), text: $searchText, minWidth: 150)
                .help("Filters the rows loaded here. Search chain looks through the whole index.")

            SortMenu(field: $sortField, ascending: $ascending, fields: PublishService.Field.sortableForStatement,
                     label: { $0.label }, defaultLabel: tab == .following ? String(localized: "Unread first") : String(localized: "Height (default)"),
                     orderApplies: sortField != nil || !tab.isLocal)

            if !tab.isLocal {
                Menu {
                    Picker("Search in", selection: $inField) {
                        Text("Any field").tag(PublishService.Field?.none)
                        ForEach(PublishService.Field.searchableForStatement) {
                            Text($0.label).tag(PublishService.Field?.some($0))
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
            }

            if tab == .following {
                Button {
                    appState.syncFollowing(force: true)
                } label: {
                    Label("Refresh", systemImage: "arrow.clockwise")
                }
                .disabled(appState.followingSyncing)
                .help("Ask the chain what the contacts you follow have stated since the last check")
            } else if tab != .drafts {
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

            Button {
                showComposer = true
            } label: {
                Label("Declare", systemImage: "text.quote")
            }
            .buttonStyle(.borderedProminent)
            .disabled(!session.canSign)
            .help(session.canSign
                  ? "Write a formal statement and carve it"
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
        if tab == .following {
            FollowingStatusLine(
                kind: .statement, count: followed.count,
                unread: unreadIds.count,
                markAllRead: markAllFollowedRead
            )
        } else {
        HStack(spacing: 10) {
            if tab == .drafts {
                Text("\(drafts.count) draft\(drafts.count == 1 ? "" : "s") — nothing here is on the chain")
                    .font(.caption).foregroundStyle(.secondary)
            } else {
                Text("\(rows.count) shown\(total.map { " of \($0)" } ?? "")")
                    .font(.caption).foregroundStyle(.secondary)
                if showingCache {
                    countChip(String(localized: "offline — showing the cached copy"), color: .orange)
                }
            }
            Spacer(minLength: 0)
        }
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
        }
    }

    // MARK: - list

    private var list: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 0) {
                ForEach(filtered) { statement in
                    row(statement)
                        .padding(.vertical, 10)
                        .padding(.horizontal, 16)
                    Divider()
                }
                if !tab.isLocal {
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
    private func row(_ statement: Statement) -> some View {
        HStack(alignment: .top, spacing: 12) {
            // The thumbnail reads the statement in full, as a Text's does;
            // the publisher's details are on the "By" line below.
            Button {
                if statement.onChain == false { editingDraft = statement } else { open(statement) }
            } label: {
                FidAvatarView(fid: statement.publisher ?? "", size: 40)
            }
            .buttonStyle(.plain)
            .help(statement.onChain == false ? "" : String(localized: "Read the statement"))
            .overlay(alignment: .bottomTrailing) {
                if statement.onChain != false {
                    Button { open(statement) } label: {
                        Image(systemName: "doc.text.fill")
                            .font(.system(size: 9, weight: .bold))
                            .foregroundStyle(.white)
                            .frame(width: 18, height: 18)
                            .background(Circle().fill(.black.opacity(0.6)))
                    }
                    .buttonStyle(.plain)
                    .offset(x: 3, y: 3)
                    .help("Read the statement")
                }
            }

            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Text(statement.name)
                        .font(.body.bold())
                        .lineLimit(1)
                        .truncationMode(.middle)

                    if statement.publisher == session.liveFid { chip(String(localized: "Mine"), color: .blue) }
                    if tab == .following, unreadIds.contains(statement.id) {
                        chip(FollowingTab.newLabel, color: .green)
                    }
                    if statement.onChain == false {
                        chip(String(localized: "Draft"), color: .gray)
                    } else if statement.onChain == nil {
                        chip(String(localized: "Broadcast"), color: .orange)
                    }

                    Spacer(minLength: 8)

                    if let t = statement.birthTime {
                        Text(Self.dateFormatter.string(from: Date(timeIntervalSince1970: TimeInterval(t))))
                            .font(.caption)
                            .foregroundStyle(.tertiary)
                    }
                }

                if let content = statement.content, !content.isEmpty {
                    Text(content)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }

                fidLine(String(localized: "By"), statement.publisher)

                if statement.onChain == false {
                    HStack(spacing: 8) {
                        Button {
                            editingDraft = statement
                        } label: {
                            Label("Edit", systemImage: "pencil")
                        }
                        .controlSize(.regular)
                        Button("Discard", role: .destructive) { discardDraft(statement) }
                            .controlSize(.regular)
                    }
                    .padding(.top, 2)
                }
            }
        }
        .contentShape(Rectangle())
        .onTapGesture {
            if statement.onChain == false { editingDraft = statement } else { open(statement) }
        }
        .contextMenu {
            if statement.onChain == false {
                Button("Edit draft") { editingDraft = statement }
                Button("Discard draft", role: .destructive) { discardDraft(statement) }
            } else {
                Button("Read") { open(statement) }
            }
            Button("Copy statement ID") { copyToPasteboard(statement.id) }
            if let publisher = statement.publisher {
                Button("Copy publisher FID") { copyToPasteboard(publisher) }
            }
        }
    }

    /// Thin wrapper over the shared ``FidLine`` so the pane keeps
    /// supplying its own resolved-name map. The line itself — the
    /// copy-on-click, the hover affordance, the way into the FID's
    /// details page — lives in one place now.
    private func fidLine(_ label: String, _ fid: String?) -> some View {
        FidLine(label, fid, name: fid.flatMap { names[$0] })
    }

    // MARK: - loading

    private func clearRows() {
        rows = []
        total = nil
        cursor = nil
        hasMore = false
        chainQuery = nil
        loadError = nil
        showingCache = false
    }

    private func loadLocal() {
        do {
            drafts = try session.statements.drafts()
            if rows.isEmpty, tab == .mine {
                rows = try session.statements.all().filter {
                    $0.onChain != false && $0.publisher == session.liveFid
                }
                showingCache = !rows.isEmpty
            }
            loadError = nil
        } catch {
            loadError = String(describing: error)
        }
    }

    /// A new sort reloads a chain tab; a local tab re-sorts as it draws.
    private func resort() {
        guard !tab.isLocal else { return }
        Task { if chainQuery != nil { await searchChain() } else { await refresh() } }
    }

    private func refresh() async {
        guard !tab.isLocal else { return }
        loading = true
        defer { loading = false }
        do {
            let page = try await session.publish.fetchStatements(
                publisher: tab.isMine ? session.liveFid : nil,
                sortField: sortField, ascending: ascending,
                size: Self.pageSize
            )
            rows = page.rows
            total = page.total
            cursor = page.last
            hasMore = page.rows.count >= Self.pageSize
            chainQuery = nil
            loadError = nil
            showingCache = false
            // Only Mine owns the cache — caching Discover would fill
            // this identity's store with strangers' declarations.
            if tab == .mine {
                // Authoritative only when this page was the whole
                // shelf; otherwise the rows we did not fetch would be
                // pruned as if the chain had dropped them.
                _ = try? session.statements.replaceChainRows(
                    with: page.rows, complete: !hasMore
                )
            }
            await resolveNames(for: page.rows)
        } catch {
            clearRows()
            loadError = String(describing: error)
            loadLocalFallback()
        }
    }

    private func loadLocalFallback() {
        guard rows.isEmpty, tab == .mine else { return }
        if let cached = try? session.statements.all().filter({
            $0.onChain != false && $0.publisher == session.liveFid
        }), !cached.isEmpty {
            rows = cached
            showingCache = true
        }
    }

    private func loadMore() async {
        guard !loadingMore, let cursor else { return }
        loadingMore = true
        defer { loadingMore = false }
        do {
            let page: PublishService.Page<Statement>
            if let q = chainQuery {
                page = try await session.publish.searchStatements(
                    query: q, inField: inField,
                    publisher: tab.isMine ? session.liveFid : nil,
                    sortField: sortField, ascending: ascending,
                    after: cursor, size: Self.pageSize
                )
            } else {
                page = try await session.publish.fetchStatements(
                    publisher: tab.isMine ? session.liveFid : nil,
                    sortField: sortField, ascending: ascending, after: cursor, size: Self.pageSize
                )
            }
            let known = Set(rows.map(\.id))
            rows.append(contentsOf: page.rows.filter { !known.contains($0.id) })
            self.cursor = page.last
            hasMore = page.rows.count >= Self.pageSize
            await resolveNames(for: page.rows)
        } catch {
            actionError = String(describing: error)
        }
    }

    private func searchChain() async {
        let q = searchText.trimmingCharacters(in: .whitespaces)
        guard !q.isEmpty else { return }
        loading = true
        defer { loading = false }
        do {
            let page = try await session.publish.searchStatements(
                query: q, inField: inField,
                publisher: tab.isMine ? session.liveFid : nil,
                sortField: sortField, ascending: ascending,
                size: Self.pageSize
            )
            rows = page.rows
            total = page.total
            cursor = page.last
            hasMore = page.rows.count >= Self.pageSize
            chainQuery = q
            loadError = nil
            showingCache = false
            searchText = ""
            await resolveNames(for: page.rows)
        } catch {
            loadError = String(describing: error)
        }
    }

    private func resolveNames(for statements: [Statement]) async {
        var wanted = Set<String>()
        for s in statements {
            if let p = s.publisher, !p.isEmpty, names[p] == nil { wanted.insert(p) }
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

    // MARK: - following

    private func loadFollowing() {
        followed = (try? session.following.statements()) ?? []
        let records = followed.map(\.record)
        Task { await resolveNames(for: records) }
    }

    /// Open the reader, and mark a followed row read on the way.
    private func open(_ statement: Statement) {
        reading = statement
        if (try? session.following.markRead(.statement, id: statement.id)) == true {
            if let i = followed.firstIndex(where: { $0.id == statement.id }) { followed[i].unread = false }
            appState.reloadFollowingUnread()
        }
    }

    private func markAllFollowedRead() {
        try? session.following.markAllRead(.statement)
        loadFollowing()
        appState.reloadFollowingUnread()
    }

    private func discardDraft(_ statement: Statement) {
        _ = try? session.statements.remove(id: statement.id)
        loadLocal()
        actionError = nil
        actionNote = String(localized: "Draft discarded.")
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
            case .following:
                FollowingEmptyContent(kind: .statement)
            case .mine:
                Label("You haven't made a statement", systemImage: "text.quote")
                    .font(.headline)
                Text("A statement is a formal declaration carved onto the chain under your FID — a notice, a commitment, a public position. Unlike everything else in Publish, the text itself goes into the transaction rather than to DISK, so nobody can take it down. And unlike everything else, it cannot be edited or deleted afterwards. That is what it is for.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            case .discover:
                Label("Nothing declared yet", systemImage: "globe")
                    .font(.headline)
                Text("This is every statement on the chain, not just yours. If it is empty, nobody has made one on this index yet.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            case .drafts:
                Label("No drafts", systemImage: "tray")
                    .font(.headline)
                Text("Write a statement and choose Save draft to keep it here without carving it. A draft is the only form of a statement you can still change your mind about — once carved, that is the end of it.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private var noMatchCard: some View {
        card {
            Label("No loaded row matches “\(searchText)”", systemImage: "magnifyingglass")
                .font(.headline)
            Text("This searched the \(source.count) row\(source.count == 1 ? "" : "s") loaded here. Chain ▸ Search chain looks through the whole index.")
                .font(.callout)
                .foregroundStyle(.secondary)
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
