import Foundation
import Observation
import FCCore
import FCDomain

/// Release Sync's state for one vault and FID, held by ``AppState`` so it
/// outlives the pane: leave during a scan or a run and come back to it
/// still going, its log and progress intact, and no way to start a second
/// run beside it.
@Observable
@MainActor
final class ReleaseSyncModel {
    struct RepoRow: Identifiable {
        var id: String { path }
        let path: String
        var manifest: ReleaseManifest?
        var manifestError: String?
        var releases: [GitHubReleases.Release] = []
        var tag: String?
        var releaseError: String?
        /// Nil until `gh` has said; a repo it cannot say is treated as private.
        var isPrivate: Bool?
        var privacyError: String?

        /// May its files go onto DISK?
        var diskAllowed: Bool { isPrivate == false }
    }

    struct Row: Identifiable {
        var id: String { key }
        let key: String
        let kind: String
        let title: String
        let detail: String
        let action: ReleaseAction
    }

    /// The file going up now.
    struct Upload: Equatable {
        let key: String
        let name: String
        /// A GitHub upload: `gh` reports nothing until done.
        let toGitHub: Bool
        var file = TransferProgress()
        /// Any bytes went: a file already on DISK sends none.
        var sentAny = false
    }

    let session: ActiveSession
    let signer: String

    var repos: [RepoRow] = []
    /// Folders from before lists were kept per FID, offered once to a FID
    /// that has no list of its own yet.
    var legacyPaths: [String] = []
    var busy: String?
    var plan: ReleasePlan?
    var choices: [String: String] = [:]
    var selected: Set<String> = []
    var error: String?
    var events: [ReleaseRunEvent] = []
    var runTask: Task<Void, Never>?
    /// Carve without putting any file on DISK. Back off after each run:
    /// left on by mistake, records would go out naming files nobody can
    /// fetch.
    var skipDisk = false
    private(set) var upload: Upload?
    /// All of the run's DISK uploads, when it has more than one; kept
    /// between files.
    private(set) var overall: TransferProgress?
    /// "File 2 of 5", beside ``overall``.
    private(set) var overallPosition: String?
    let reviews = ReleaseReviewCoordinator()

    @ObservationIgnored private var scans: [RepoScan] = []
    @ObservationIgnored private var chain: ReleaseChainState?
    /// Scans again while carves are pending, so they turn unchanged on
    /// their own once a block takes them.
    @ObservationIgnored private var pendingWatch: Task<Void, Never>?
    /// This run's DISK files by key, with their sizes where known.
    @ObservationIgnored private var diskPlan: [String: Int64?] = [:]
    @ObservationIgnored private var diskIndex = 0
    @ObservationIgnored private var diskDoneBytes: Int64 = 0

    /// Where folders were kept when one list served every vault and FID.
    private static let legacyReposKey = "releaseSync.repos"

    init(session: ActiveSession) {
        self.session = session
        self.signer = session.liveFid
        loadRepos()
    }

    /// Lock, or back to choosing the main FID: nothing more goes out.
    func tearDown() {
        pendingWatch?.cancel()
        runTask?.cancel()
        reviews.finish()
    }

    var isRunning: Bool { runTask != nil }

    // MARK: - repos

    /// This FID's folder list, in this vault's data folder.
    private var reposURL: URL { session.dataDirectory.appendingPathComponent("release-sync/\(signer).repos.json") }

    private func loadRepos() {
        guard let data = try? Data(contentsOf: reposURL),
              let paths = try? JSONDecoder().decode([String].self, from: data) else {
            legacyPaths = UserDefaults.standard.stringArray(forKey: Self.legacyReposKey) ?? []
            return
        }
        repos = paths.map { RepoRow(path: $0) }
        Task { await refreshRepos() }
    }

    func useLegacyPaths() {
        repos = legacyPaths.map { RepoRow(path: $0) }
        saveRepos()
        Task { await refreshRepos() }
    }

    func add(_ urls: [URL]) {
        for url in urls where !repos.contains(where: { $0.path == url.path }) {
            repos.append(RepoRow(path: url.path))
        }
        saveRepos()
        Task { await refreshRepos() }
    }

    func remove(_ path: String) {
        repos.removeAll { $0.path == path }
        saveRepos()
    }

    func saveRepos() {
        legacyPaths = []
        do {
            try FileManager.default.createDirectory(at: reposURL.deletingLastPathComponent(), withIntermediateDirectories: true)
            try JSONEncoder().encode(repos.map(\.path)).write(to: reposURL, options: .atomic)
        } catch {
            self.error = String(localized: "Could not save the folder list: \(String(describing: error))")
        }
    }

    private struct RepoInfo: Sendable {
        var manifest: ReleaseManifest?
        var manifestError: String?
        var releases: [GitHubReleases.Release] = []
        var releaseError: String?
        var isPrivate: Bool?
        var privacyError: String?
    }

    /// Reads each manifest, lists its GitHub releases and asks whether the
    /// repo is private (via `gh`). `force` re-reads rows already loaded, so
    /// a manifest added or edited since the folder was added is picked up;
    /// the chosen tag is kept while that release still exists.
    func refreshRepos(force: Bool = false) async {
        for row in repos where force || (row.manifest == nil && row.manifestError == nil) {
            let path = row.path
            let info: RepoInfo = await Task.detached {
                var info = RepoInfo()
                do {
                    info.manifest = try ReleaseManifest.load(repo: URL(fileURLWithPath: path))
                } catch {
                    info.manifestError = String(describing: error)
                    return info
                }
                let m = info.manifest!
                let github = GitHubReleases(repo: m.github)
                do {
                    info.isPrivate = try github.isPrivate()
                } catch {
                    info.privacyError = String(localized: "Cannot tell whether \(m.github) is private, so its files stay off DISK: \(String(describing: error))")
                }
                guard !(m.codes ?? []).isEmpty || !(m.apps ?? []).isEmpty || !(m.works ?? []).isEmpty else {
                    return info
                }
                do {
                    info.releases = try github.releases()
                } catch {
                    info.releaseError = String(localized: "Cannot list releases: \(String(describing: error))")
                }
                return info
            }.value
            guard let i = repos.firstIndex(where: { $0.path == path }) else { continue }
            let previousTag = repos[i].tag
            repos[i].manifest = info.manifest
            repos[i].manifestError = info.manifestError
            repos[i].releases = info.releases
            repos[i].releaseError = info.releaseError
            repos[i].isPrivate = info.isPrivate
            repos[i].privacyError = info.privacyError
            repos[i].tag = info.releases.contains(where: { $0.tagName == previousTag })
                ? previousTag : ReleaseScanner.defaultTag(info.releases)
        }
    }

    // MARK: - scan

    private var workDir: URL { session.dataDirectory.appendingPathComponent("release-sync/work/\(signer)") }
    var logURL: URL { session.dataDirectory.appendingPathComponent("release-sync/\(signer).json") }

    /// Scan, then keep scanning while carves are pending.
    func scanAndWatch() {
        Task {
            await scan()
            watchPending()
        }
    }

    /// - Parameter keepLog: keep the run log and notes on screen: the
    ///   scan after a run, or one while carves are pending.
    func scan(keepLog: Bool = false) async {
        if !keepLog {
            error = nil
            events = []
        }
        busy = String(localized: "Reading manifests…")
        defer { busy = nil }
        await refreshRepos(force: true)
        busy = String(localized: "Reading \(signer.elidingMiddle(head: 6, tail: 4))'s registry…")
        do {
            let hasWorks = repos.contains { !($0.manifest?.works ?? []).isEmpty }
            let fetched = try await ReleaseChainState.fetch(owner: signer, fapi: session.fapi, works: hasWorks)
            let scanner = ReleaseScanner(workDir: workDir)
            var out: [RepoScan] = []
            for row in repos where row.manifest != nil {
                busy = String(localized: "Scanning \(URL(fileURLWithPath: row.path).lastPathComponent)…")
                let root = URL(fileURLWithPath: row.path), tag = row.tag
                var scan = try await Task.detached { try await scanner.scan(root: root, tag: tag) }.value
                scan.diskAllowed = row.diskAllowed
                out.append(scan)
            }
            scans = out
            chain = fetched
            replan()
        } catch {
            self.error = [self.error, String(localized: "Scan failed: \(String(describing: error))")].compactMap { $0 }.joined(separator: "\n")
        }
    }

    /// While carves are pending and confirm normally, scan again each
    /// minute (a block's time) for up to half an hour. A stale pending
    /// carve needs the user, so it does not keep the watch going.
    func watchPending() {
        pendingWatch?.cancel()
        pendingWatch = Task { @MainActor [weak self] in
            for _ in 0..<30 {
                guard let self, let plan = self.plan, self.runTask == nil else { return }
                let waiting = self.rows(plan).contains {
                    if case .pending(_, _, _, let stale) = $0.action { return !stale }
                    return false
                }
                guard waiting else { return }
                try? await Task.sleep(for: .seconds(60))
                guard !Task.isCancelled, self.runTask == nil, self.busy == nil else { return }
                await self.scan(keepLog: true)
            }
        }
    }

    func replan() {
        guard let chain else { return }
        let p = ReleasePlanner.plan(scans: scans, chain: chain, owner: signer, choices: choices,
                                    log: ReleaseRunLog.load(logURL))
        plan = p
        selected = Set(carvable(p).filter { carveJson($0.key, in: p).error == nil }.map(\.key))
    }

    func choose(_ id: String?, for key: String) {
        choices[key] = id
        replan()
    }

    func forget(_ key: String) {
        try? ReleaseRunLog.forget(key, at: logURL)
        replan()
    }

    // MARK: - plan

    func rows(_ plan: ReleasePlan) -> [Row] {
        plan.protocols.map { Row(key: ReleasePlanner.choiceKey(protocol: $0.doc.ref), kind: String(localized: "Protocol"),
                                 title: "\($0.doc.ref)V\($0.doc.ver) \($0.doc.name)", detail: $0.doc.relativePath, action: $0.action) }
        + plan.codes.map { Row(key: ReleasePlanner.choiceKey(code: $0.local.entry.name), kind: String(localized: "Code"),
                               title: "\($0.local.entry.name) \($0.local.tag)",
                               detail: String(localized: "\(String($0.local.fileCount)) files, \(ByteCountFormatter.string(fromByteCount: Int64($0.local.byteCount), countStyle: .file))"),
                               action: $0.action) }
        + plan.apps.map { Row(key: ReleasePlanner.choiceKey(app: $0.local.entry.stdName), kind: String(localized: "App"),
                              title: "\($0.local.entry.stdName) \($0.local.tag)", detail: $0.local.asset.name, action: $0.action) }
        + plan.works.map { Row(key: $0.key, kind: $0.local.entry.kind.label, title: $0.local.entry.title,
                               detail: $0.local.fileName + ($0.local.size.map { ", " + ByteCountFormatter.string(fromByteCount: $0, countStyle: .file) } ?? ""),
                               action: $0.action) }
    }

    func carvable(_ plan: ReleasePlan) -> [Row] { rows(plan).filter { $0.action.carves } }

    /// The carve's JSON as it would go out (ids from this run shown as
    /// placeholders), or why it cannot.
    func carveJson(_ key: String, in plan: ReleasePlan) -> (json: String?, error: String?) {
        do {
            if let item = plan.protocols.first(where: { ReleasePlanner.choiceKey(protocol: $0.doc.ref) == key }) {
                return (try ReleaseCarves.protocolCarve(item).json(), nil)
            }
            if let item = plan.codes.first(where: { ReleasePlanner.choiceKey(code: $0.local.entry.name) == key }) {
                return (try ReleaseCarves.codeCarve(item, ids: nil).json(), nil)
            }
            if let item = plan.apps.first(where: { ReleasePlanner.choiceKey(app: $0.local.entry.stdName) == key }) {
                return (try ReleaseCarves.appCarve(item, ids: nil).json(), nil)
            }
            if let item = plan.works.first(where: { $0.key == key }) {
                return (try ReleaseCarves.workCarve(item, ids: nil).json(), nil)
            }
        } catch {
            return (nil, String(describing: error))
        }
        return (nil, nil)
    }

    /// A root that lists its members goes with any of them: selecting a
    /// member selects it, and deselecting it deselects them.
    func select(_ key: String, _ on: Bool) {
        guard on else {
            selected.remove(key)
            if let root = plan?.protocols.first(where: { ReleasePlanner.choiceKey(protocol: $0.doc.ref) == key }),
               let members = root.members {
                selected.subtract(members.map { ReleasePlanner.choiceKey(protocol: $0.ref) })
            }
            return
        }
        selected.insert(key)
        if let plan { selected = plan.addingRoots(to: selected) }
    }

    func selectAll() {
        guard let plan else { return }
        selected = Set(carvable(plan).filter { carveJson($0.key, in: plan).error == nil }.map(\.key))
    }

    // MARK: - DISK

    /// Repos whose files will stay off DISK in a run now, by name.
    var privateRepoNames: [String] {
        repos.filter { $0.manifest != nil && !$0.diskAllowed }
            .map { URL(fileURLWithPath: $0.path).lastPathComponent }
    }

    /// Why a repo's files stay off DISK, by its root folder.
    private func offDiskPolicy() -> @Sendable (URL) -> String? {
        if skipDisk {
            let why = String(localized: "“Carve only” is on")
            return { _ in why }
        }
        let allowed = Set(repos.filter(\.diskAllowed).map { URL(fileURLWithPath: $0.path).standardizedFileURL.path })
        let privateRoots = Set(repos.filter { $0.isPrivate == true }.map { URL(fileURLWithPath: $0.path).standardizedFileURL.path })
        let isPrivate = String(localized: "the repo is private")
        let unknown = String(localized: "it is not known whether the repo is private")
        return { root in
            let path = root.standardizedFileURL.path
            if allowed.contains(path) { return nil }
            return privateRoots.contains(path) ? isPrivate : unknown
        }
    }

    private func apply(_ t: ReleaseTransfer) {
        switch t {
        case .diskStarted(let key, let name, let bytes):
            diskIndex += 1
            let count = max(diskPlan.count, diskIndex)
            var u = Upload(key: key, name: name, toGitHub: false)
            u.file.restart(total: bytes)
            upload = u
            if count > 1 {
                overallPosition = String(localized: "File \(String(diskIndex)) of \(String(count))")
                if overall == nil {
                    var p = TransferProgress()
                    p.restart(total: diskPlan.values.reduce(0) { $0 + ($1 ?? 0) })
                    overall = p
                }
            }
        case .diskSent(let sent, let total):
            guard var u = upload, !u.toGitHub else { return }
            if u.file.total != total {
                // The size the plan had was off, or unknown.
                overall?.resize(total: (overall?.total ?? 0) + total - (u.file.total ?? 0))
                u.file.resize(total: total)
            }
            u.file.advance(to: sent)
            u.sentAny = true
            upload = u
            overall?.advance(to: diskDoneBytes + sent)
        case .diskFinished(let key):
            guard let u = upload, u.key == key, !u.toGitHub else { return }
            if u.sentAny {
                diskDoneBytes += u.file.total ?? u.file.received
            } else {
                // Already on DISK: nothing went, so it leaves the count
                // rather than skewing the speed.
                overall?.resize(total: max(0, (overall?.total ?? 0) - (u.file.total ?? 0)))
            }
            overall?.advance(to: diskDoneBytes)
            upload = nil
        case .githubStarted(let key, let name):
            upload = Upload(key: key, name: name, toGitHub: true)
        case .githubFinished(let key):
            guard let u = upload, u.key == key, u.toGitHub else { return }
            upload = nil
        }
    }

    // MARK: - run

    func startRun(reviewEach: Bool) {
        guard let plan, runTask == nil else { return }
        let keys = selected
        events = []
        pendingWatch?.cancel()
        var runner = ReleaseRunner(backend: SessionReleaseBackend(session: session), logURL: logURL)
        runner.offDisk = offDiskPolicy()
        let meter = ReleaseTransferMeter { [weak self] in self?.apply($0) }
        runner.transfer = meter.send
        diskPlan = runner.diskFiles(plan, selected: keys)
        diskIndex = 0
        diskDoneBytes = 0
        upload = nil
        overall = nil
        overallPosition = nil
        runTask = Task { @MainActor in
            defer { runTask = nil }
            if reviewEach {
                runner.reviewer = CoordinatorReviewer(coordinator: reviews)
                let titles = Dictionary(uniqueKeysWithValues: rows(plan).map { ($0.key, "\($0.kind) \($0.title)") })
                reviews.begin(titles: titles, total: keys.count)
            }
            defer { if reviewEach { reviews.finish() } }
            do {
                // Each carve goes through the wallet's usual approval: the
                // transaction dialog when "confirm before signing" is on.
                try await runner.run(plan, selected: keys) { event in
                    Task { @MainActor in
                        self.events.append(event)
                        self.reviews.note(event)
                    }
                }
            } catch is CancellationError {
                events.append(.failed(key: "", "stopped"))
            } catch {
                self.error = String(localized: "Run stopped: \(String(describing: error))")
            }
            upload = nil
            overall = nil
            overallPosition = nil
            skipDisk = false
            // What went out is pending until the chain shows it, so the
            // chain is read again now and then each block while it is.
            replan()
            let manifests = Set(events.compactMap { if case .manifestUpdated(let f) = $0 { return f }; return nil })
            let written = events.compactMap { if case .pidWritten(let f) = $0 { return f }; return nil }
            var notes: [String] = []
            if !written.isEmpty {
                notes.append(String(localized: "PIDs were written into \(String(written.count)) documents. Commit them: \(written.joined(separator: ", "))"))
            }
            let lists = events.compactMap { if case .membersWritten(let f) = $0 { return f }; return nil }
            if !lists.isEmpty {
                notes.append(String(localized: "Member lists were written into \(lists.joined(separator: ", ")). Commit them."))
            }
            if !manifests.isEmpty {
                notes.append(String(localized: "Review edits were written into \(manifests.sorted().joined(separator: ", ")). Commit them too."))
            }
            if !notes.isEmpty { self.error = [self.error, notes.joined(separator: "\n")].compactMap { $0 }.joined(separator: "\n") }
            runTask = nil
            await scan(keepLog: true)
            watchPending()
        }
    }

    func stopRun() {
        runTask?.cancel()
        reviews.answer(.failure(CancellationError()))
    }

    /// Stop from the working state. A carve may be mid-broadcast, and
    /// cancelling it would leave it unknown whether it went out, so the run
    /// stops at the next review instead. Waiting for a block has nothing in
    /// flight, so that stops at once.
    func stopAfterCurrent() {
        if reviews.isWaitingForBlock {
            stopRun()
        } else {
            reviews.stopRequested = true
        }
    }
}

/// Hands a run's transfer reports to the main actor, the bytes-sent ones
/// at most five times a second.
final class ReleaseTransferMeter: @unchecked Sendable {
    private let lock = NSLock()
    private var drawnAt = Date.distantPast
    private let deliver: @MainActor (ReleaseTransfer) -> Void

    init(deliver: @escaping @MainActor (ReleaseTransfer) -> Void) {
        self.deliver = deliver
    }

    var send: @Sendable (ReleaseTransfer) -> Void {
        { [self] t in
            if case .diskSent = t {
                lock.lock()
                let now = Date()
                let due = now.timeIntervalSince(drawnAt) >= 0.2
                if due { drawnAt = now }
                lock.unlock()
                guard due else { return }
            }
            Task { @MainActor in self.deliver(t) }
        }
    }
}
