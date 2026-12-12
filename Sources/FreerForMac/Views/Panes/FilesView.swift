import SwiftUI
import UniformTypeIdentifiers
import AppKit
import FCCore
import FCDomain
import FCUI

/// Files pane — the Mac port of Android's `DataActivity` + `HatFileOpener`.
///
/// Lists the raw HATs (cipher HATs are an implementation detail of the
/// upload path and stay hidden), and drives the whole file lifecycle:
/// register, open, upload to DISK, download, and remove.
///
/// **Registering references, it does not copy.** Adding a file records
/// its path, so the row you see points at the user's own file in place.
/// That is why rows can go stale — moved, deleted, or edited behind the
/// app's back — and why every row shows where its bytes actually are.
struct FilesView: View {
    @Environment(AppState.self) private var appState
    let session: ActiveSession

    @State private var rows: [Hat] = []
    @State private var sortKey: FileSort?
    @State private var ascending = false
    @State private var statuses: [String: RowStatus] = [:]
    @State private var loadError: String?
    @State private var search = ""

    @State private var banner: Banner?
    /// Whether this view is on screen, so a result that comes after the
    /// user has left goes to the window's notices instead.
    @State private var presence = PanePresence()

    @State private var detailHat: Hat?
    @State private var pendingDelete: Hat?
    @State private var pendingUpload: Hat?
    @State private var showImport = false
    @State private var exportHat: Hat?
    @State private var isDropTargeted = false
    @State private var publishTarget: PublishTarget?

    /// A file being published as a work: its HAT's prefill, the local
    /// copy the composer uploads, and the protocol chosen.
    private struct PublishTarget: Identifiable {
        let id = UUID()
        let kind: Hat.WorkKind
        let draft: Hat.WorkDraft
        let file: URL
    }

    /// Where a row's bytes live right now — recomputed on load, and
    /// after anything that could move them.
    private enum RowStatus: Equatable {
        case localOnly
        case bothPlaces
        case remoteOnly
        case staleReference
        case missing

        var label: String {
            switch self {
            case .localOnly:       return String(localized: "On this Mac")
            case .bothPlaces:      return String(localized: "Local + DISK")
            case .remoteOnly:      return String(localized: "On DISK")
            case .staleReference:  return String(localized: "File changed")
            case .missing:         return String(localized: "No copy")
            }
        }

        var color: Color {
            switch self {
            case .localOnly:      return .blue
            case .bothPlaces:     return .green
            case .remoteOnly:     return .purple
            case .staleReference: return .orange
            case .missing:        return .gray
            }
        }

        var help: String {
            switch self {
            case .localOnly:
                return String(localized: "The file is on this Mac but not backed up to a DISK service.")
            case .bothPlaces:
                return String(localized: "Available locally and stored (encrypted) on a DISK service.")
            case .remoteOnly:
                return String(localized: "Stored on DISK. Opening it will download a copy first.")
            case .staleReference:
                return String(localized: "The original file was edited, so it no longer matches this record. Add it again to keep the new version.")
            case .missing:
                return String(localized: "No local file and nothing on DISK — only the record remains.")
            }
        }
    }

    /// Transfers are kept by ``TransferCenter``, so one started here goes
    /// on, and shows, after the user has looked at another pane.
    private static func uploadKey(_ id: String) -> String { "files.upload:" + id }
    private static func downloadKey(_ id: String) -> String { "files.download:" + id }

    private func transfer(_ id: String) -> TransferCenter.Transfer? {
        appState.transfers.transfer(Self.uploadKey(id)) ?? appState.transfers.transfer(Self.downloadKey(id))
    }

    private struct Banner: Identifiable {
        enum Kind { case info, success, failure }
        let id = UUID()
        let kind: Kind
        let text: String
        /// Copying the DID/txid matters more than the sentence around it.
        var copyValue: String?
    }

    // MARK: - body

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            PaneHeader(session: session)
            Divider()
            toolbar
            if let banner { bannerView(banner) }
            if let loadError {
                card {
                    CopyableLabel(String(localized: "Couldn't load files"), systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.red)
                    CopyableText(loadError, font: .callout).foregroundStyle(.red)
                }
            } else {
                list
            }
            Spacer(minLength: 0)
        }
        .padding()
        .frame(minWidth: 560)
        .tracksPresence(presence)
        .onAppear(perform: reload)
        .onDrop(of: [.fileURL], isTargeted: $isDropTargeted) { providers in
            handleDrop(providers)
            return true
        }
        .overlay {
            if isDropTargeted {
                RoundedRectangle(cornerRadius: 12)
                    .strokeBorder(Color.accentColor, style: StrokeStyle(lineWidth: 2, dash: [6]))
                    .padding(4)
                    .allowsHitTesting(false)
            }
        }
        .sheet(item: $detailHat) { hat in
            HatDetailSheet(session: session, hat: hat) { detailHat = nil; reload() }
        }
        .sheet(item: $exportHat) { hat in
            HatExportSheet(hat: hat) { exportHat = nil }
        }
        .sheet(item: $publishTarget) { target in
            publishSheet(target)
        }
        .sheet(isPresented: $showImport) {
            HatImportSheet(session: session) { imported in
                showImport = false
                if let imported {
                    banner = Banner(kind: .success,
                                    text: String(localized: "Imported \(String(imported)) file record(s). Use Download to fetch their contents."))
                }
                reload()
            }
        }
        .alert(deleteTitle, isPresented: deleteBinding) {
            Button("Cancel", role: .cancel) { pendingDelete = nil }
            Button("Remove local copy", role: .destructive) {
                if let hat = pendingDelete { removeLocal(hat) }
                pendingDelete = nil
            }
            Button("Delete record", role: .destructive) {
                if let hat = pendingDelete { deleteRecord(hat) }
                pendingDelete = nil
            }
        } message: {
            Text("""
            “Remove local copy” frees space: it deletes copies this app made and forgets where the file was, keeping the record so you can download it again.

            “Delete record” removes the entry entirely. Neither option ever deletes your own file — the app only references it.
            """)
        }
        .alert("Upload \(pendingUpload?.displayName ?? "file") to DISK?", isPresented: uploadBinding) {
            Button("Cancel", role: .cancel) { pendingUpload = nil }
            Button("Store for now") {
                if let hat = pendingUpload { Task { await upload(hat, permanent: false) } }
                pendingUpload = nil
            }
            Button("Store permanently") {
                if let hat = pendingUpload { Task { await upload(hat, permanent: true) } }
                pendingUpload = nil
            }
        } message: {
            Text("""
            The file is encrypted with a fresh key before it leaves this Mac; only your key can unlock it.

            “Store for now” keeps it for a limited time and costs less. “Store permanently” pays once to keep it indefinitely.
            """)
        }
    }

    // MARK: - toolbar

    private var toolbar: some View {
        HStack(spacing: 12) {
            SearchField(String(localized: "Search name, description, type, location…"), text: $search, maxWidth: 320)

            SortMenu(field: $sortKey, ascending: $ascending, fields: FileSort.allCases,
                         label: { $0.label }, defaultLabel: String(localized: "Default"),
                         orderApplies: sortKey != nil)

            Spacer()

            Button {
                showImport = true
            } label: {
                Label("Import record", systemImage: "square.and.arrow.down.on.square")
            }
            .help("Paste or open a HAT record shared from another device")

            Button(action: addFiles) {
                Label("Add files", systemImage: "plus")
            }
            .buttonStyle(.borderedProminent)
            .help("Reference files on this Mac — they are not copied")
        }
    }

    @ViewBuilder
    private func bannerView(_ banner: Banner) -> some View {
        HStack(spacing: 6) {
            Image(systemName: {
                switch banner.kind {
                case .info:    return "info.circle"
                case .success: return "checkmark.seal"
                case .failure: return "exclamationmark.triangle"
                }
            }())
            if let copyValue = banner.copyValue {
                CopyableText(display: banner.text, copy: copyValue, font: .caption)
            } else {
                CopyableText(banner.text, font: .caption)
            }
            Spacer(minLength: 0)
            Button {
                self.banner = nil
            } label: {
                Image(systemName: "xmark.circle.fill")
            }
            .buttonStyle(.borderless)
        }
        .foregroundStyle({
            switch banner.kind {
            case .info:    return Color.secondary
            case .success: return Color.green
            case .failure: return Color.orange
            }
        }())
    }

    // MARK: - list

    private var visibleRows: [Hat] {
        let needle = search.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let found = needle.isEmpty ? rows : rows.filter { $0.matches(query: needle) }
        guard let key = sortKey else { return found }
        return LocalSort.sorted(found, ascending: ascending, by: key.value)
    }

    @ViewBuilder
    private var list: some View {
        if rows.isEmpty {
            card {
                Label("No files yet", systemImage: "folder")
                    .foregroundStyle(.secondary)
                Text("Drag files here, or use Add files. Files stay where they are — Freer records where to find them and can back them up, encrypted, to a DISK service.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        } else if visibleRows.isEmpty {
            card {
                Label("Nothing matches “\(search)”", systemImage: "magnifyingglass")
                    .foregroundStyle(.secondary)
            }
        } else {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 0) {
                    ForEach(visibleRows, id: \.id) { hat in
                        row(hat)
                            .padding(.vertical, 10)
                            .padding(.horizontal, 16)
                        Divider()
                    }
                }
                .background(Color(NSColor.controlBackgroundColor))
                .clipShape(RoundedRectangle(cornerRadius: 12))
            }
        }
    }

    @ViewBuilder
    private func row(_ hat: Hat) -> some View {
        let id = hat.id ?? ""
        let status = statuses[id] ?? .missing

        HStack(alignment: .top, spacing: 12) {
            Image(systemName: Self.icon(for: hat))
                .font(.title3)
                .foregroundStyle(.secondary)
                .frame(width: 40, height: 40)
                .background(Circle().fill(Color.secondary.opacity(0.1)))

            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Text(hat.displayName)
                        .font(.body.bold())
                        .lineLimit(1)
                        .truncationMode(.middle)
                    chip(status.label, color: status.color).help(status.help)
                }

                HStack(spacing: 8) {
                    if let size = hat.size {
                        Text(Self.formatBytes(size))
                    }
                    if let type = hat.mimeType {
                        Text(type)
                    }
                    if let last = hat.last {
                        Text(Self.formatDate(last))
                    }
                }
                .font(.caption)
                .foregroundStyle(.tertiary)

                CopyableText(
                    display: id.elidingMiddle(head: 10, tail: 8),
                    copy: id,
                    font: .system(.caption2, design: .monospaced)
                )
                .foregroundStyle(.tertiary)

                if let transfer = transfer(id) {
                    VStack(alignment: .leading, spacing: 2) {
                        if let phase = transfer.phase {
                            Text(phase).font(.caption).foregroundStyle(.secondary)
                        } else {
                            Text(transfer.direction == .upload ? "Uploading" : "Downloading")
                                .font(.caption).foregroundStyle(.secondary)
                            TransferProgressLine(progress: transfer.progress)
                        }
                    }
                    .frame(maxWidth: 360, alignment: .leading)
                }
            }

            Spacer(minLength: 8)

            rowActions(hat, status: status)
        }
    }

    @ViewBuilder
    private func rowActions(_ hat: Hat, status: RowStatus) -> some View {
        let id = hat.id ?? ""
        HStack(spacing: 4) {
            if transfer(id) != nil {
                ProgressView().controlSize(.small)
            } else {
                Button { detailHat = hat } label: { Image(systemName: "info.circle") }
                    .buttonStyle(.borderless)
                    .help("Show every field of this record")

                if status != .missing {
                    Button { Task { await open(hat) } } label: {
                        Image(systemName: "arrow.up.forward.app")
                    }
                    .buttonStyle(.borderless)
                    .help(status == .remoteOnly
                          ? "Download a copy and open it"
                          : "Open in the default app")
                }

                if status == .localOnly || status == .bothPlaces {
                    Button { revealInFinder(hat) } label: { Image(systemName: "folder") }
                        .buttonStyle(.borderless)
                        .help("Reveal in Finder")
                }

                if status == .localOnly || status == .bothPlaces {
                    Button { pendingUpload = hat } label: { Image(systemName: "icloud.and.arrow.up") }
                        .buttonStyle(.borderless)
                        .disabled(!session.canSign)
                        .help(session.canSign
                              ? "Encrypt and back up to a DISK service"
                              : "Watch-only identity — no key to encrypt with")
                }

                if status == .remoteOnly || status == .missing, hat.hasDiskSource {
                    Button { Task { await download(hat) } } label: {
                        Image(systemName: "icloud.and.arrow.down")
                    }
                    .buttonStyle(.borderless)
                    .help("Fetch a copy from DISK")
                }

                publishMenu(hat, status: status)

                Button { exportHat = hat } label: { Image(systemName: "square.and.arrow.up") }
                    .buttonStyle(.borderless)
                    .help("Share this record — the JSON another device needs to fetch the file")

                Button(role: .destructive) { pendingDelete = hat } label: {
                    Image(systemName: "trash")
                }
                .buttonStyle(.borderless)
                .help("Remove the local copy, or delete the record")
            }
        }
        .foregroundStyle(.secondary)
    }

    // MARK: - publish

    /// Publish this file as a FEIP21/23/24/25 work. The kind its type
    /// suggests is listed first; the rest stay available, because a PDF
    /// may be a book and a GIF may be a video to its owner.
    @ViewBuilder
    private func publishMenu(_ hat: Hat, status: RowStatus) -> some View {
        let local = status == .localOnly || status == .bothPlaces
        let guess = (try? hat.toWorkDraft())?.kind
        let kinds = (guess.map { [$0] } ?? []) + Hat.WorkKind.allCases.filter { $0 != guess }
        Menu {
            ForEach(kinds, id: \.self) { kind in
                Button(Self.label(kind) + (kind == guess ? " (suggested)" : "")) {
                    startPublish(hat, as: kind)
                }
            }
        } label: {
            Image(systemName: "megaphone")
        }
        .menuStyle(.borderlessButton)
        .menuIndicator(.hidden)
        .fixedSize()
        .disabled(!local || !session.canSign)
        .help(!session.canSign ? "Watch-only identity — no key to sign a carve with"
              : local ? "Publish this file on chain as a text, image, sound or video"
              : "Download the file first — publishing uploads it from this Mac")
    }

    private static func label(_ kind: Hat.WorkKind) -> String {
        switch kind {
        case .text:  return String(localized: "Publish as Text…")
        case .image: return String(localized: "Publish as Image…")
        case .sound: return String(localized: "Publish as Sound…")
        case .video: return String(localized: "Publish as Video…")
        }
    }

    private func startPublish(_ hat: Hat, as kind: Hat.WorkKind) {
        guard let id = hat.id else { return }
        do {
            let draft = try hat.toWorkDraft()
            guard case .available(let url) = try session.files.resolve(hatId: id) else {
                banner = Banner(kind: .failure, text: String(localized: "The file is no longer on this Mac. Download it, then publish."))
                refreshStatuses()
                return
            }
            publishTarget = PublishTarget(kind: kind, draft: draft, file: url)
        } catch {
            banner = Banner(kind: .failure, text: String(describing: error))
        }
    }

    @ViewBuilder
    private func publishSheet(_ target: PublishTarget) -> some View {
        switch target.kind {
        case .text:
            PublishTextComposer(session: session, draft: target.draft, file: target.file) { result in
                switch result {
                case .carved(let record): published(record.title, id: record.id)
                case .updated(let txid):  published(nil, id: txid)
                case .draft:              savedDraft()
                case .cancelled:          publishTarget = nil
                }
            }
        case .image, .sound, .video:
            PublishMediaComposer(session: session, kind: Self.mediaKind(target.kind),
                                 draft: target.draft, file: target.file) { result in
                switch result {
                case .carved(let record): published(record.title, id: record.id)
                case .updated(let txid):  published(nil, id: txid)
                case .draft:              savedDraft()
                case .cancelled:          publishTarget = nil
                }
            }
        }
    }

    private static func mediaKind(_ kind: Hat.WorkKind) -> MediaKind {
        switch kind {
        case .image: return .image
        case .sound: return .sound
        default:     return .video
        }
    }

    private func published(_ title: String?, id: String) {
        publishTarget = nil
        banner = Banner(kind: .success,
                        text: String(localized: "Published “\(title ?? "the work")”. It is on DISK unencrypted and carved on chain."),
                        copyValue: id)
        reload()
    }

    private func savedDraft() {
        publishTarget = nil
        banner = Banner(kind: .info, text: String(localized: "Saved as a draft in Publish. Nothing was uploaded or carved."))
        reload()
    }

    // MARK: - loading

    private func reload() {
        do {
            rows = try session.hats.sortedByLastDesc()
            loadError = nil
            refreshStatuses()
        } catch {
            loadError = String(describing: error)
        }
    }

    /// Recompute where each row's bytes are. `resolve` heals the record
    /// as a side effect (pruning dead paths, detaching edited files),
    /// so this doubles as the pane's self-repair pass.
    private func refreshStatuses() {
        var next: [String: RowStatus] = [:]
        for hat in rows {
            guard let id = hat.id else { continue }
            let remote = hat.hasDiskSource
            do {
                switch try session.files.resolve(hatId: id) {
                case .available:
                    next[id] = remote ? .bothPlaces : .localOnly
                case .modified:
                    next[id] = .staleReference
                case .unavailable:
                    next[id] = remote ? .remoteOnly : .missing
                }
            } catch {
                next[id] = remote ? .remoteOnly : .missing
            }
        }
        statuses = next
    }

    // MARK: - registering

    private func addFiles() {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = true
        panel.canChooseDirectories = false
        panel.canChooseFiles = true
        panel.message = String(localized: "Files stay where they are — Freer records where to find them.")
        panel.prompt = String(localized: "Add")
        guard panel.runModal() == .OK else { return }
        register(urls: panel.urls)
    }

    private func handleDrop(_ providers: [NSItemProvider]) {
        Task {
            var urls: [URL] = []
            for provider in providers {
                if let url = try? await provider.loadFileURL() { urls.append(url) }
            }
            await MainActor.run { register(urls: urls) }
        }
    }

    private func register(urls: [URL]) {
        guard !urls.isEmpty else { return }
        var added = 0
        var failures: [String] = []
        for url in urls {
            do {
                try session.files.registerFile(at: url)
                added += 1
            } catch {
                failures.append("\(url.lastPathComponent): \(String(describing: error))")
            }
        }
        if failures.isEmpty {
            banner = Banner(kind: .success, text: String(localized: "Added \(String(added)) file\(added == 1 ? "" : "s")."))
        } else {
            banner = Banner(
                kind: added > 0 ? .info : .failure,
                text: String(localized: "Added \(String(added)); couldn't add \(String(failures.count)) — \(failures.joined(separator: "; "))")
            )
        }
        reload()
    }

    // MARK: - row actions

    /// A result of an action begun with `route`: in the banner while this
    /// view is on screen, else in the window's notices.
    private func show(_ route: OutcomeRoute, _ result: Banner) {
        route.deliver(result.text, failure: result.kind == .failure, copy: result.copyValue) {
            banner = result
        }
    }

    private func open(_ hat: Hat) async {
        let route = appState.outcomeRoute(presence)
        guard let id = hat.id else { return }
        if let url = try? session.files.localURL(hatId: id) {
            FileOpening.open(url, named: hat.displayName)
            return
        }
        // Remote-only: fetch first, then open — Android's HatFileOpener
        // does the same rather than telling the user to download twice.
        do {
            let url = try await performDownload(hat)
            FileOpening.open(url, named: hat.displayName)
            reload()
        } catch {
            show(route, Banner(kind: .failure, text: String(localized: "Couldn't open \(hat.displayName): \(describe(error))")))
        }
    }

    private func revealInFinder(_ hat: Hat) {
        guard let id = hat.id, let url = try? session.files.localURL(hatId: id) else { return }
        // An app-managed copy is stored under its DID, so reveal the
        // named staging copy instead — a Finder window selecting 64
        // hex characters tells the user nothing about which file it is.
        FileOpening.reveal(url, named: hat.displayName)
    }

    private func upload(_ hat: Hat, permanent: Bool) async {
        let route = appState.outcomeRoute(presence)
        guard let id = hat.id else { return }
        guard let pubkey = session.liveKeyInfo.pubkey else {
            show(route, Banner(kind: .failure, text: String(localized: "This identity has no pubkey, so the file key can't be sealed.")))
            return
        }
        let sync = session.hatSync
        do {
            // Joins an upload of this file already going, rather than
            // paying DISK for it twice.
            let result = try await appState.transfers.run(
                Self.uploadKey(id), name: hat.displayName, direction: .upload,
                total: hat.size, phase: String(localized: "Encrypting…")
            ) { reporter in
                try await sync.upload(hatId: id, permanent: permanent, ownPubkey: pubkey, progress: reporter.sent)
            }
            show(route, Banner(
                kind: .success,
                text: String(localized: "Backed up \(hat.displayName) — encrypted copy \(result.cipherHat.id?.elidingMiddle(head: 8, tail: 6) ?? "")"),
                copyValue: result.cipherHat.id
            ))
            reload()
        } catch {
            show(route, Banner(kind: .failure, text: String(localized: "Upload failed for \(hat.displayName): \(describe(error))")))
        }
    }

    private func download(_ hat: Hat) async {
        let route = appState.outcomeRoute(presence)
        guard let id = hat.id else { return }
        do {
            _ = try await performDownload(hat)
            show(route, Banner(kind: .success, text: String(localized: "Downloaded \(hat.displayName).")))
            reload()
        } catch {
            show(route, Banner(kind: .failure, text: String(localized: "Download failed for \(hat.displayName): \(describe(error))")))
        }
    }

    private func performDownload(_ hat: Hat) async throws -> URL {
        guard let id = hat.id else { throw HatSyncService.Failure.hatNotFound("") }
        // A HAT carrying a plaintext key (one shared with us) needs no
        // private key at all; otherwise we decrypt with our own.
        let privkey: Data? = session.canSign ? try? session.livePrikey() : nil
        let sync = session.hatSync
        // Open and Download share one key: either joins the other.
        return try await appState.transfers.run(
            Self.downloadKey(id), name: hat.displayName, direction: .download, total: hat.size
        ) { reporter in
            try await sync.download(hatId: id, privkey: privkey, progress: reporter.received)
        }
    }

    private func removeLocal(_ hat: Hat) {
        guard let id = hat.id else { return }
        do {
            try session.files.removeLocalData(hatId: id)
            banner = Banner(kind: .info, text: String(localized: "Removed local copies of \(hat.displayName). Your own file was not touched."))
            reload()
        } catch {
            banner = Banner(kind: .failure, text: String(localized: "Couldn't remove local data: \(describe(error))"))
        }
    }

    private func deleteRecord(_ hat: Hat) {
        guard let id = hat.id else { return }
        do {
            try session.files.delete(hatId: id)
            banner = Banner(kind: .info, text: String(localized: "Deleted the record for \(hat.displayName). Your own file was not touched."))
            reload()
        } catch {
            banner = Banner(kind: .failure, text: String(localized: "Couldn't delete: \(describe(error))"))
        }
    }

    // MARK: - alert bindings

    private var deleteTitle: String {
        String(localized: "Remove \(pendingDelete?.displayName ?? "file")?")
    }

    private var deleteBinding: Binding<Bool> {
        Binding(get: { pendingDelete != nil }, set: { if !$0 { pendingDelete = nil } })
    }

    private var uploadBinding: Binding<Bool> {
        Binding(get: { pendingUpload != nil }, set: { if !$0 { pendingUpload = nil } })
    }

    // MARK: - small helpers

    private func card(@ViewBuilder _ content: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 8, content: content)
            .padding(20)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color(NSColor.controlBackgroundColor))
            .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    private func chip(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.caption2.bold())
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(Capsule().fill(color.opacity(0.15)))
            .foregroundStyle(color)
    }

    private func describe(_ error: Error) -> String {
        if let e = error as? HatSyncService.Failure { return e.description }
        if let e = error as? DiskService.Failure { return e.description }
        if let e = error as? FileVault.Failure { return e.description }
        return String(describing: error)
    }

    static func icon(for hat: Hat) -> String {
        guard let mime = hat.mimeType?.lowercased() else { return "doc" }
        if mime.hasPrefix("image/") { return "photo" }
        if mime.hasPrefix("video/") { return "film" }
        if mime.hasPrefix("audio/") { return "music.note" }
        if mime.contains("pdf") { return "doc.richtext" }
        if mime.hasPrefix("text/") { return "doc.text" }
        if mime.contains("zip") || mime.contains("compressed") { return "archivebox" }
        return "doc"
    }

    static func formatBytes(_ bytes: Int64) -> String {
        ByteCountFormatter.string(fromByteCount: bytes, countStyle: .file)
    }

    static func formatDate(_ epochMs: Int64) -> String {
        let date = Date(timeIntervalSince1970: Double(epochMs) / 1000)
        let f = DateFormatter()
        f.dateStyle = .medium
        f.timeStyle = .short
        return f.string(from: date)
    }
}

// MARK: - drag & drop helper

extension NSItemProvider {
    /// Bridge the callback-based file-URL load into async/await.
    func loadFileURL() async throws -> URL? {
        try await withCheckedThrowingContinuation { continuation in
            _ = loadObject(ofClass: URL.self) { url, error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume(returning: url)
                }
            }
        }
    }
}
