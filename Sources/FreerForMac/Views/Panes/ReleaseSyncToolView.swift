import SwiftUI
import AppKit
import FCCore
import FCDomain
import FCUI

/// The Release Sync pane, under Tools in the sidebar.
struct ReleaseSyncPaneView: View {
    let session: ActiveSession
    @Environment(AppState.self) private var appState

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            PaneHeader(session: session)
            Divider()
            ScrollView {
                // Each live FID has its own folders, log and work, in a
                // model AppState keeps, so a scan or run goes on, and shows,
                // while the user is on another pane.
                ReleaseSyncToolView(session: session, model: appState.releaseSync(for: session))
                    .id(session.dataDirectory.path + "/" + session.liveFid)
                    .padding(20)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color(NSColor.controlBackgroundColor))
                    .clipShape(RoundedRectangle(cornerRadius: 12))
            }
            Spacer(minLength: 0)
        }
        .padding()
        .frame(minWidth: 480)
    }
}

/// Release Sync: after a GitHub release, publish or update the protocols,
/// codes and apps that changed, signed by this identity. See
/// RELEASE_SYNC_SPEC.md.
///
/// Scan → review → carve. Nothing is spent before the user presses Carve
/// and confirms the count. The state is ``ReleaseSyncModel``'s; this only
/// shows it.
struct ReleaseSyncToolView: View {
    let session: ActiveSession
    @Bindable var model: ReleaseSyncModel
    @ObservedObject private var reviews: ReleaseReviewCoordinator
    @State private var confirming = false
    @AppStorage("releaseSync.reviewEach") private var reviewEach = true

    typealias Row = ReleaseSyncModel.Row

    init(session: ActiveSession, model: ReleaseSyncModel) {
        self.session = session
        self.model = model
        self.reviews = model.reviews
    }

    private var signer: String { model.signer }
    private var running: Bool { model.isRunning }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Release Sync").font(.headline)
            Text("Publishes or updates the protocols, codes, apps and works of your repos on chain, signed by \(signer.elidingMiddle(head: 8, tail: 6)). Each repo needs a \(ReleaseManifest.fileName) at its root.")
                .font(.callout).foregroundStyle(.secondary)
            if !session.canSign {
                CopyableLabel(String(localized: "This identity is watch-only, so it can scan but not carve."), systemImage: "eye")
                    .foregroundStyle(.orange).font(.callout)
            }

            reposSection

            HStack {
                Button(model.plan == nil ? "Scan" : "Scan again") { model.scanAndWatch() }
                    .disabled(model.busy != nil || model.repos.isEmpty || running)
                if let busy = model.busy {
                    ProgressView().controlSize(.small)
                    Text(busy).font(.caption).foregroundStyle(.secondary)
                }
            }
            if let error = model.error {
                CopyableLabel(error, systemImage: "exclamationmark.triangle").foregroundStyle(.orange).font(.callout)
            }
            if running, model.upload != nil || model.overall != nil {
                ReleaseUploadProgress(model: model)
            }
            if let plan = model.plan { planSection(plan) }
            if !model.events.isEmpty { runLog }
        }
        // One sheet for the whole reviewed run: a review page, or what the
        // carve just approved is doing. The approval dialog is its own
        // window, so it opens on top.
        .sheet(isPresented: $reviews.isOpen) {
            Group {
                if let pending = reviews.pending {
                    reviewSheet(pending.draft)
                } else {
                    ReleaseRunWorkingView(title: reviews.working.title,
                                          step: reviews.stopRequested ? String(localized: "Stopping after this carve…") : reviews.working.step,
                                          status: reviews.done == 0 ? nil : reviews.status,
                                          model: model,
                                          stop: model.stopAfterCurrent)
                }
            }
            .interactiveDismissDisabled()
        }
        .alert("Carve \(model.selected.count) \(model.selected.count == 1 ? "record" : "records")?", isPresented: $confirming) {
            Button("Carve", role: .destructive) { model.startRun(reviewEach: reviewEach) }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(confirmMessage)
        }
    }

    private var confirmMessage: String {
        var text = String(localized: "Each is a transaction signed by \(signer) and paid in miner fees. With “Confirm before signing” on, each one is shown for approval before it is signed and broadcast; declining one skips it.")
        if model.skipDisk {
            text += " " + String(localized: "“Carve only” is on: no file is put on DISK. Code archives not on their GitHub release yet are still uploaded there.")
        } else {
            text += " " + String(localized: "Documents, code archives, app files and works are carved onto DISK permanently, and archives are uploaded to their GitHub releases.")
            let kept = model.privateRepoNames
            if !kept.isEmpty {
                text += " " + String(localized: "Files of \(kept.joined(separator: ", ")) stay off DISK: private, or not known to be public.")
            }
        }
        return text
    }

    // MARK: - repos

    private var reposSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Repos").font(.subheadline.bold())
                Spacer()
                Button("Add Folder…", action: addRepo).disabled(running)
            }
            if !model.legacyPaths.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Folders are now kept for each FID. Before, one list served every FID: \(model.legacyPaths.map { URL(fileURLWithPath: $0).lastPathComponent }.joined(separator: ", ")).")
                        .font(.caption).foregroundStyle(.secondary)
                    HStack {
                        Button("Use Them for \(signer.elidingMiddle(head: 6, tail: 4))") { model.useLegacyPaths() }
                        Button("Start Empty") { model.saveRepos() }
                    }
                }
            } else if model.repos.isEmpty {
                Text("Add the folders of your local clones that \(signer.elidingMiddle(head: 6, tail: 4)) releases, such as Freeverse, FreerForMac, Freer, FreeverseExplorer.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            ForEach($model.repos) { $repo in
                HStack(alignment: .firstTextBaseline) {
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text(URL(fileURLWithPath: repo.path).lastPathComponent).bold()
                            if repo.isPrivate == true {
                                Label("Private", systemImage: "lock.fill")
                                    .font(.caption).foregroundStyle(.secondary)
                                    .help("A private repo: its files are never put on DISK, where anyone could fetch them.")
                            }
                        }
                        if let m = repo.manifest {
                            Text("\(m.github) · \(m.codes?.count ?? 0) codes · \(m.apps?.count ?? 0) apps · \(m.works?.count ?? 0) works · protocols in \((m.protocolDirs ?? []).joined(separator: ", ").ifEmpty("—"))")
                                .font(.caption).foregroundStyle(.secondary)
                            if let required = m.owner, required != signer {
                                Text("Signed by \(required.elidingMiddle(head: 8, tail: 6)): switch to that FID to carve this repo.")
                                    .font(.caption).foregroundStyle(.orange)
                            }
                        } else if let e = repo.manifestError {
                            Text(e).font(.caption).foregroundStyle(.orange)
                        }
                        if let e = repo.releaseError {
                            Text(e).font(.caption).foregroundStyle(.orange)
                        }
                        if let e = repo.privacyError {
                            Text(e).font(.caption).foregroundStyle(.orange)
                        }
                    }
                    Spacer()
                    if !repo.releases.isEmpty {
                        Picker("Release", selection: $repo.tag) {
                            ForEach(repo.releases, id: \.tagName) { r in
                                Text(r.tagName + (r.isPrerelease ? " (pre)" : "")).tag(Optional(r.tagName))
                            }
                        }
                        .labelsHidden().frame(maxWidth: 220)
                    }
                    Button {
                        model.remove(repo.path)
                    } label: { Image(systemName: "minus.circle") }
                        .buttonStyle(.borderless).disabled(running)
                }
            }
        }
    }

    private func addRepo() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.allowsMultipleSelection = true
        panel.prompt = String(localized: "Add")
        guard panel.runModal() == .OK else { return }
        model.add(panel.urls)
    }

    // MARK: - plan

    @ViewBuilder
    private func planSection(_ plan: ReleasePlan) -> some View {
        let all = model.rows(plan)
        let todo = all.filter { $0.action.carves }
        let attention = all.filter {
            switch $0.action {
            case .blocked, .ambiguous, .invalid: return true
            default: return false
            }
        }
        let unchanged = all.filter { if case .unchanged = $0.action { return true }; return false }
        let pendingRows = all.filter { if case .pending = $0.action { return true }; return false }

        Divider()
        // The buttons keep their full labels; when the pane is narrow it
        // is the summary that wraps.
        HStack {
            Text("\(todo.count) to carve · \(pendingRows.count) pending · \(attention.count) need attention · \(unchanged.count) unchanged")
                .font(.subheadline.bold())
                .layoutPriority(-1)
            Spacer()
            Group {
                Button("Select All") { model.selectAll() }
                    .disabled(running)
                Button("Select None") { model.selected = [] }.disabled(running)
                if running {
                    Button("Stop", action: model.stopRun)
                } else {
                    Button {
                        confirming = true
                    } label: {
                        Text("Carve \(model.selected.count) \(model.selected.count == 1 ? "record" : "records")").frame(minWidth: 90)
                    }
                    .keyboardShortcut(.defaultAction)
                    .disabled(model.selected.isEmpty || !session.canSign)
                }
            }
            .fixedSize()
        }

        Toggle("Review each record before carving", isOn: $reviewEach)
            .disabled(running)
            .help("Open the Publish or Update page for each record, with the fields that come from the repo locked. Edits to codes, apps and works are written back to freeverse-release.json.")
        Toggle("Carve only: don’t put files on DISK", isOn: $model.skipDisk)
            .disabled(running)
            .help("Carve the records without storing their documents, archives, app files or works on DISK. Code archives not on their GitHub release yet are still uploaded there. Turns itself off after the run.")

        ForEach(todo) { row in carveRow(row, plan) }

        if !pendingRows.isEmpty {
            Text("Pending").font(.subheadline.bold()).padding(.top, 6)
            Text("Carved, not on chain yet. Scanned again each minute until a block takes them.")
                .font(.caption).foregroundStyle(.secondary)
            ForEach(pendingRows) { row in pendingRow(row) }
        }
        if !attention.isEmpty {
            Text("Needs attention").font(.subheadline.bold()).padding(.top, 6)
            ForEach(attention) { row in attentionRow(row) }
        }
        if !plan.problems.isEmpty {
            DisclosureGroup("\(plan.problems.count) skipped files and warnings") {
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(plan.problems, id: \.self) { Text($0).font(.caption).textSelection(.enabled) }
                }.frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        let orphans = plan.orphanProtocols.map { String(localized: "Protocol \($0.type ?? "")\($0.sn ?? "") \($0.name ?? "") · \($0.id.prefix(12))…") }
            + plan.orphanCodes.map { String(localized: "Code \($0.name ?? "") · \($0.id.prefix(12))…") }
            + plan.orphanApps.map { String(localized: "App \($0.stdName ?? "") · \($0.id.prefix(12))…") }
        if !orphans.isEmpty {
            DisclosureGroup("\(orphans.count) on chain but not in these repos (left alone)") {
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(orphans, id: \.self) { Text($0).font(.caption).textSelection(.enabled) }
                }.frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        if !unchanged.isEmpty {
            DisclosureGroup("\(unchanged.count) unchanged") {
                VStack(alignment: .leading, spacing: 2) {
                    ForEach(unchanged) { Text("\($0.kind) \($0.title)").font(.caption) }
                }.frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }

    private func carveRow(_ row: Row, _ plan: ReleasePlan) -> some View {
        let built = model.carveJson(row.key, in: plan)
        let isOn = Binding(
            get: { model.selected.contains(row.key) },
            set: { model.select(row.key, $0) })
        return VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .firstTextBaseline) {
                Toggle("", isOn: isOn).labelsHidden().disabled(built.error != nil || running)
                badge(row.action)
                Text("\(row.kind) · \(row.title)").bold()
                Text(row.detail).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                Spacer()
                status(for: row.key)
            }
            if let e = built.error {
                Text(e).font(.caption).foregroundStyle(.red).textSelection(.enabled)
            } else if let json = built.json {
                DisclosureGroup("OP_RETURN, \(json.utf8.count) bytes") {
                    Text(json).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }.font(.caption)
            }
        }
        .padding(8)
        .background(Color(NSColor.textBackgroundColor))
        .clipShape(RoundedRectangle(cornerRadius: 6))
    }

    private func attentionRow(_ row: Row) -> some View {
        HStack(alignment: .firstTextBaseline) {
            badge(row.action)
            Text("\(row.kind) · \(row.title)").bold()
            switch row.action {
            case .blocked(let id, let reason):
                Text("\(reason) (\(id.prefix(12))…)").font(.caption).foregroundStyle(.secondary)
            case .invalid(let why):
                Text(why).font(.caption).foregroundStyle(.secondary)
            case .ambiguous(let ids):
                Text("\(ids.count) records on chain; pick the one to update:").font(.caption)
                Picker("", selection: Binding(
                    get: { model.choices[row.key] },
                    set: { model.choose($0, for: row.key) })) {
                    Text("—").tag(Optional<String>.none)
                    ForEach(ids, id: \.self) { Text($0.prefix(16) + "…").tag(Optional($0)) }
                }.labelsHidden().frame(maxWidth: 200)
            default:
                EmptyView()
            }
            Spacer()
        }
        .font(.callout)
    }

    private func pendingRow(_ row: Row) -> some View {
        HStack(alignment: .firstTextBaseline) {
            badge(row.action)
            Text("\(row.kind) · \(row.title)").bold()
            if case .pending(_, let txid, let since, let stale) = row.action {
                CopyableText(display: String(txid.prefix(12)) + "…", copy: txid,
                             font: .system(.caption, design: .monospaced))
                Text(since, style: .relative).font(.caption).foregroundStyle(.secondary)
                Text("ago").font(.caption).foregroundStyle(.secondary)
                Spacer()
                if stale {
                    Text("Possibly dropped").font(.caption).foregroundStyle(.orange)
                    Button("Carve Again") { model.forget(row.key) }
                    .fixedSize()
                    .disabled(running)
                    .help("Forget this carve so it can be carved again. Check the txid first: if it did confirm, carving again makes a duplicate.")
                }
            } else {
                Spacer()
            }
        }
        .font(.callout)
    }

    private func badge(_ action: ReleaseAction) -> some View {
        let (text, color): (String, Color) = {
            switch action {
            case .publish: return ("publish", .green)
            case .update: return ("update", .blue)
            case .unchanged: return ("same", .secondary)
            case .blocked: return ("blocked", .orange)
            case .ambiguous: return ("choose", .orange)
            case .invalid: return ("invalid", .red)
            case .pending(_, _, _, let stale): return ("pending", stale ? .orange : .purple)
            }
        }()
        return Text(text).font(.caption.bold()).foregroundStyle(color)
            .padding(.horizontal, 5).padding(.vertical, 1)
            .overlay(RoundedRectangle(cornerRadius: 4).stroke(color.opacity(0.6)))
    }

    @ViewBuilder
    private func status(for key: String) -> some View {
        if let last = model.events.last(where: { $0.key == key }) {
            switch last {
            case .carved(_, let txid):
                CopyableText(display: String(txid.prefix(12)) + "…", copy: txid, font: .system(.caption, design: .monospaced))
                    .foregroundStyle(.green)
            case .failed(_, let why):
                Text(why).font(.caption).foregroundStyle(.red).lineLimit(2).help(why)
            case .skipped(_, let why):
                Text(why).font(.caption).foregroundStyle(.secondary)
            case .step(_, let what):
                Text(what + "…").font(.caption).foregroundStyle(.secondary)
            default:
                EmptyView()
            }
        }
    }

    // MARK: - review

    @ViewBuilder
    private func reviewSheet(_ draft: ReleaseDraft) -> some View {
        switch draft {
        case .protocol(let c):
            let spec = ProtocolSpec(id: c.targetId ?? "release-review", type: c.type, sn: c.sn, ver: c.ver, did: c.did,
                                    name: c.name, lang: c.lang, desc: c.desc, prePid: c.preDid, home: c.home,
                                    owner: signer, waiters: c.waiters)
            PublishProtocolSheet(
                session: session, target: c.targetId == nil ? .draft(spec) : .update(spec),
                review: ReleaseReview(original: c, status: reviews.status) { decision in
                    switch decision {
                    case .carve(let edited): reviews.answer(.success(.protocol(edited)))
                    case .skip: reviews.answer(.success(nil))
                    case .stop: reviews.answer(.failure(CancellationError()))
                    }
                }
            ) { _ in }
        case .code(let c):
            let code = Code(id: c.targetId ?? "release-review", name: c.name, ver: c.ver, did: c.did, desc: c.desc,
                            langs: c.langs, home: c.home, protocols: c.protocols, waiters: c.waiters, owner: signer)
            PublishCodeSheet(
                session: session, target: c.targetId == nil ? .draft(code) : .update(code),
                review: ReleaseReview(original: c, status: reviews.status) { decision in
                    switch decision {
                    case .carve(let edited): reviews.answer(.success(.code(edited)))
                    case .skip: reviews.answer(.success(nil))
                    case .stop: reviews.answer(.failure(CancellationError()))
                    }
                }
            ) { _ in }
        case .app(let c):
            let app = AppRecord(id: c.targetId ?? "release-review", stdName: c.stdName, localNames: c.localNames,
                                types: c.types, desc: c.desc, ver: c.ver, home: c.home, downloads: c.downloads,
                                waiters: c.waiters, protocols: c.protocols, codes: c.codes, services: c.services,
                                owner: signer)
            PublishAppSheet(
                session: session, target: c.targetId == nil ? .draft(app) : .update(app),
                review: ReleaseReview(original: c, status: reviews.status) { decision in
                    switch decision {
                    case .carve(let edited): reviews.answer(.success(.app(edited)))
                    case .skip: reviews.answer(.success(nil))
                    case .stop: reviews.answer(.failure(CancellationError()))
                    }
                }
            ) { _ in }
        case .work(let c):
            WorkReviewSheet(review: ReleaseReview(original: c, status: reviews.status) { decision in
                switch decision {
                case .carve(let edited): reviews.answer(.success(.work(edited)))
                case .skip: reviews.answer(.success(nil))
                case .stop: reviews.answer(.failure(CancellationError()))
                }
            })
            // A new page per record: the sheet's fields start from its carve.
            .id(c.did + (c.targetId ?? ""))
        }
    }

    private var runLog: some View {
        DisclosureGroup("Run log (\(model.events.count))") {
            VStack(alignment: .leading, spacing: 2) {
                ForEach(Array(model.events.enumerated()), id: \.offset) { _, e in
                    Text(e.line).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                }
            }.frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

private extension ReleaseRunEvent {
    var key: String? {
        switch self {
        case .step(let k, _), .carved(let k, _), .skipped(let k, _), .failed(let k, _): return k
        default: return nil
        }
    }

    var line: String {
        switch self {
        case .step(let k, let s): return "\(k): \(s)"
        case .carved(let k, let t): return String(localized: "\(k): carved \(t)")
        case .skipped(let k, let s): return String(localized: "\(k): skipped, \(s)")
        case .failed(let k, let s): return String(localized: "\(k): FAILED \(s)")
        case .waiting(let n): return String(localized: "waiting for a block: \(String(n)) carves unconfirmed")
        case .confirmCheckFailed(let why): return String(localized: "cannot check confirmations: \(why)")
        case .pidWritten(let f): return String(localized: "wrote PID into \(f)")
        case .membersWritten(let f): return String(localized: "wrote the member list into \(f)")
        case .rootOutdated(let r): return String(localized: "\(r) was not carved, so its member list on chain is out of date; scan again and carve it")
        case .manifestUpdated(let f): return String(localized: "wrote review edits into \(f)")
        case .offDisk(let k, let f, let why): return String(localized: "\(k): \(f) not put on DISK: \(why)")
        }
    }
}

private extension String {
    func ifEmpty(_ fallback: String) -> String { isEmpty ? fallback : self }
}


/// Hands each carve of a run to the Release Sync pane, which shows it in
/// its Publish/Update sheet, waits for the user's answer, and in between
/// shows what the approved carve is doing.
@MainActor
final class ReleaseReviewCoordinator: ObservableObject {
    struct Pending: Identifiable {
        let id = UUID()
        let draft: ReleaseDraft
        let resume: (Result<ReleaseDraft?, Error>) -> Void
    }

    struct Working {
        var title: String
        var step: String
    }

    @Published var isOpen = false
    @Published var pending: Pending?
    @Published var working = Working(title: String(localized: "Starting"), step: String(localized: "Preparing the first record…"))
    @Published private(set) var done = 0
    @Published private(set) var previous: ReleaseRunStatus.Outcome?
    @Published var stopRequested = false
    @Published private(set) var isWaitingForBlock = false
    private var total = 0
    private var titles: [String: String] = [:]

    var status: ReleaseRunStatus {
        ReleaseRunStatus(position: String(localized: "Record \(String(min(done + 1, max(total, 1)))) of \(String(total))"), previous: previous)
    }

    func begin(titles: [String: String], total: Int) {
        self.titles = titles
        self.total = total
        done = 0
        previous = nil
        stopRequested = false
        isWaitingForBlock = false
        working = Working(title: String(localized: "Starting"), step: String(localized: "Preparing the first record…"))
        isOpen = true
    }

    func finish() {
        if let open = pending {
            pending = nil
            open.resume(.failure(CancellationError()))
        }
        isOpen = false
    }

    func ask(_ draft: ReleaseDraft) async throws -> ReleaseDraft? {
        if stopRequested { throw CancellationError() }
        return try await withCheckedThrowingContinuation { continuation in
            pending = Pending(draft: draft) { continuation.resume(with: $0) }
        }
    }

    /// Answers the open review, if any. Answering twice is harmless.
    func answer(_ result: Result<ReleaseDraft?, Error>) {
        guard let open = pending else { return }
        // Show the working state before the sheet would otherwise sit on
        // a page whose button has already been pressed.
        if case .success(.work(let c)?) = result {
            working = Working(title: "\(c.kind.label) \(c.title)", step: String(localized: "Preparing…"))
        } else if case .success(let draft?) = result {
            working = Working(title: titles[Self.key(of: draft)] ?? String(localized: "Carving"), step: String(localized: "Preparing…"))
        } else {
            working = Working(title: String(localized: "Next record"), step: String(localized: "Preparing…"))
        }
        pending = nil
        open.resume(result)
    }

    func note(_ event: ReleaseRunEvent) {
        if case .waiting = event { isWaitingForBlock = true } else { isWaitingForBlock = false }
        switch event {
        case .step(let key, let what):
            working = Working(title: titles[key] ?? key, step: Self.describe(what))
        case .carved(let key, let txid):
            done += 1
            previous = .carved(title: titles[key] ?? key, txid: txid)
            working = Working(title: String(localized: "Next record"), step: String(localized: "Preparing…"))
        case .skipped(let key, _):
            guard titles[key] != nil else { return }
            done += 1
            previous = .skipped(title: titles[key]!)
        case .failed(let key, let why):
            guard titles[key] != nil else { return }
            done += 1
            previous = .failed(title: titles[key]!, reason: why)
        case .waiting(let n):
            working = Working(title: String(localized: "Waiting for a block"),
                              step: String(localized: "\(String(n)) carves are unconfirmed. The run goes on when some confirm; it checks every 30 seconds."))
        case .confirmCheckFailed(let why):
            isWaitingForBlock = true
            working = Working(title: String(localized: "Waiting for a block"),
                              step: String(localized: "The server cannot look the carves up, so the run cannot tell whether they confirmed. It keeps retrying every 30 seconds. \(why)"))
        case .pidWritten, .membersWritten, .rootOutdated, .manifestUpdated, .offDisk:
            break
        }
    }

    static func describe(_ step: String) -> String {
        if step == "carving" {
            return String(localized: "Signing and broadcasting. Approve the transaction if the dialog asks.")
        }
        return step.prefix(1).uppercased() + step.dropFirst() + "…"
    }

    static func key(of draft: ReleaseDraft) -> String {
        switch draft {
        case .protocol(let c): return ReleasePlanner.choiceKey(protocol: ProtocolRef(type: c.type, sn: c.sn))
        case .code(let c): return ReleasePlanner.choiceKey(code: c.name)
        case .app(let c): return ReleasePlanner.choiceKey(app: c.stdName)
        // Works are keyed by repo and file, which the carve does not carry;
        // ``answer(_:)`` titles them from the carve itself.
        case .work(let c): return "work-title:\(c.title)"
        }
    }
}

struct CoordinatorReviewer: ReleaseReviewer {
    let coordinator: ReleaseReviewCoordinator

    func review(_ draft: ReleaseDraft) async throws -> ReleaseDraft? {
        try await coordinator.ask(draft)
    }
}
