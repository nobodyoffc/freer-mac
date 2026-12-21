import SwiftUI
import AppKit
import FCCore
import FCDomain
import FCUI

// MARK: - what the compose sheet is doing

/// The three things the publish form can be opened for. One sheet rather
/// than three, because Android's `CreateAppActivity` and
/// `UpdateAppActivity` are 1 141 lines that differ in two places: which
/// button is shown, and whether the carve carries an `aid`.
enum AppComposeTarget: Identifiable {
    /// A new registration, from nothing.
    case new
    /// A local draft — still editable, still free.
    case draft(AppRecord)
    /// An on-chain record being amended. The AID does not move; only
    /// what the record says does.
    case update(AppRecord)

    var id: String {
        switch self {
        case .new:            return "new"
        case .draft(let a):   return "draft:\(a.id)"
        case .update(let a):  return "update:\(a.id)"
        }
    }

    var app: AppRecord? {
        switch self {
        case .new:                          return nil
        case .draft(let a), .update(let a): return a
        }
    }

    var isUpdate: Bool {
        if case .update = self { return true }
        return false
    }
}

// MARK: - publish / update

/// Register or amend an app — the Mac port of Android's
/// `CreateAppActivity` and `UpdateAppActivity`.
///
/// **An update resends everything.** The op replaces the record's
/// mutable half, so a field left blank here is a field cleared on chain.
/// That is not a hypothetical on this record: Android passes
/// `downloads: null` on every update, so amending an app from there
/// erases every build link it was offering (**Android issue C23**). The
/// form loads the current record, downloads included, and submits all of
/// it.
///
/// **The byte budget is spent mostly on downloads.** A build row is a
/// URL plus a 64-character digest, so three platforms cost more than the
/// whole rest of a typical record. The remaining bytes are counted live
/// off the *encoded* envelope and the carve button turns off before the
/// user can pay for a transaction that cannot relay.
struct PublishAppSheet: View {
    let session: ActiveSession
    let target: AppComposeTarget

    enum Result {
        case published(AppRecord)
        case updated(String)
        case draft
        case cancelled
    }

    let onDone: (Result) -> Void
    /// Set when Release Sync opens the sheet to review a carve.
    let review: ReleaseReview<AppCarve>?

    init(
        session: ActiveSession,
        target: AppComposeTarget,
        review: ReleaseReview<AppCarve>? = nil,
        onDone: @escaping (Result) -> Void
    ) {
        self.session = session
        self.target = target
        self.review = review
        self.onDone = onDone
        let a = target.app
        _stdName = State(initialValue: a?.stdName ?? "")
        _ver = State(initialValue: a?.ver ?? "")
        _desc = State(initialValue: a?.desc ?? "")
        _typesText = State(initialValue: (a?.types ?? []).joined(separator: ", "))
        _homeRows = State(initialValue: HomeRow.rows(from: a?.home))
        _localNameRows = State(initialValue: HomeRow.rows(from: a?.localNames))
        _downloads = State(initialValue: a?.downloads ?? [])
        _protocols = State(initialValue: a?.protocols ?? [])
        _codes = State(initialValue: a?.codes ?? [])
        _serviceIds = State(initialValue: a?.services ?? [])
        _waiters = State(initialValue: a?.waiters ?? [])
    }

    @State private var stdName: String
    @State private var ver: String
    @State private var desc: String
    /// Types, as typed. A comma-separated list of short words has
    /// nothing in it a comma can be confused with — and what will
    /// actually be carved is echoed back as chips underneath, so the
    /// parse is never a guess the user cannot see.
    @State private var typesText: String
    @State private var homeRows: [HomeRow]
    @State private var localNameRows: [HomeRow]
    @State private var downloads: [AppRecord.Download]
    @State private var protocols: [String]
    @State private var codes: [String]
    @State private var serviceIds: [String]
    @State private var waiters: [String]
    @State private var names: [String: String] = [:]

    @State private var pick: FidPickerRequest?
    @State private var pickingProtocols = false
    @State private var pickingCodes = false
    @State private var busy = false
    @State private var progressNote: String?
    @State private var error: String?

    private var trimmedName: String {
        stdName.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// The types the carve will carry, in the order typed, empties and
    /// duplicates dropped.
    private var types: [String] {
        var seen = Set<String>()
        var out: [String] = []
        for part in typesText.split(separator: ",") {
            let t = part.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !t.isEmpty, seen.insert(t.lowercased()).inserted else { continue }
            out.append(t)
        }
        return out
    }

    private var home: [String: String]? {
        let map = HomeRow.map(from: homeRows)
        return map.isEmpty ? nil : map
    }

    private var localNames: [String: String]? {
        let map = HomeRow.map(from: localNameRows)
        return map.isEmpty ? nil : map
    }

    /// Only the rows worth carving — the same pruning the builder does,
    /// so the budget and the chips agree with the payload.
    private var carvableDownloads: [AppRecord.Download] {
        downloads.compactMap(\.pruned)
    }

    private var remaining: Int {
        AppFeip.remainingDescBytes(
            aid: target.isUpdate ? (target.app?.id ?? "") : nil,
            stdName: trimmedName,
            localNames: localNames,
            types: types.isEmpty ? nil : types,
            desc: desc,
            ver: ver,
            home: home,
            downloads: carvableDownloads.isEmpty ? nil : carvableDownloads,
            waiters: waiters.isEmpty ? nil : waiters,
            protocols: protocols.isEmpty ? nil : protocols,
            codes: codes.isEmpty ? nil : codes,
            services: serviceIds.isEmpty ? nil : serviceIds
        )
    }

    private var canCarve: Bool {
        !trimmedName.isEmpty && remaining >= 0 && session.canSign && !busy
    }

    private var heading: String {
        if review != nil { return target.isUpdate ? String(localized: "Review: update") : String(localized: "Review: publish") }
        switch target {
        case .new:    return String(localized: "Publish an app")
        case .draft:  return String(localized: "Edit draft")
        case .update: return String(localized: "Update this app")
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(heading).font(.title3.bold())

            Text("Everything below goes onto the chain in the clear, signed by \(session.liveFid.elidingMiddle(head: 8, tail: 8)). The app itself is not carved — only where to get it and what digest it should have.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            if review != nil {
                ReleaseReviewNote(status: review?.status, text: String(localized: "From the release. The standard name, version and download come from the GitHub release asset and are locked. Edits to the description, types, local names, code and protocols are written back to freeverse-release.json."))
            }

            if target.isUpdate {
                CopyableLabel(String(localized: "An update replaces what the record says. A field left blank here is a field cleared on chain — downloads included."), systemImage: "exclamationmark.triangle")
                    .font(.caption)
                    .foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }

            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    HStack(spacing: 10) {
                        field(String(localized: "Standard name")) {
                            TextField("What the app is called", text: $stdName)
                                .disabled(review != nil)
                                .fieldInputStyle()
                        }
                        field(String(localized: "Version")) {
                            TextField("e.g. 1.4.2", text: $ver)
                                .disabled(review != nil)
                                .fieldInputStyle()
                        }
                        .frame(maxWidth: 140)
                    }

                    field(String(localized: "Description")) {
                        VStack(alignment: .leading, spacing: 4) {
                            TextEditor(text: $desc)
                                .font(.body)
                                .fieldEditorStyle(minHeight: 70, maxHeight: 140)
                            HStack {
                                Text(remaining >= 0
                                     ? "\(remaining) bytes left"
                                     : "\(-remaining) bytes over the limit")
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(remaining < 0 ? .red : (remaining < 256 ? .orange : .secondary))
                                Spacer()
                                Text("The whole registration rides in one transaction — \(AppFeip.maxOpReturnSize) bytes for everything on this form, and a download row costs its link plus its digest.")
                                    .font(.caption2)
                                    .foregroundStyle(.tertiary)
                            }
                        }
                    }

                    field(String(localized: "Types")) {
                        VStack(alignment: .leading, spacing: 5) {
                            TextField("wallet, im, browser — comma separated", text: $typesText)
                                .fieldInputStyle()
                            if types.isEmpty {
                                Text("None — the registration does not say what kind of app this is.")
                                    .font(.caption2)
                                    .foregroundStyle(.tertiary)
                            } else {
                                // What will actually be carved, read back
                                // from the parse rather than from the box.
                                HStack(spacing: 4) {
                                    ForEach(types, id: \.self) { type in
                                        Text(type)
                                            .font(.caption2)
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 2)
                                            .background(Capsule().fill(Color.secondary.opacity(0.15)))
                                    }
                                }
                            }
                        }
                    }

                    field(String(localized: "Downloads")) {
                        DownloadsEditor(session: session, downloads: $downloads)
                            .disabled(review != nil)
                    }

                    field(String(localized: "Where to read about it")) {
                        HomeMapEditor(
                            rows: $homeRows,
                            emptyText: String(localized: "Nowhere — the registration names the app without saying where to read about it."),
                            keyPlaceholder: "site",
                            valuePlaceholder: "https://…",
                            addLabel: String(localized: "Add a link")
                        )
                    }

                    field(String(localized: "Local names")) {
                        HomeMapEditor(
                            rows: $localNameRows,
                            emptyText: String(localized: "None — readers see the standard name."),
                            keyPlaceholder: "zh",
                            valuePlaceholder: String(localized: "what to call it in that language"),
                            addLabel: String(localized: "Add a local name")
                        )
                    }

                    field(String(localized: "Code it is built from")) {
                        CodeIdListEditor(
                            session: session,
                            ids: $codes,
                            onPick: { pickingCodes = true }
                        )
                    }

                    field(String(localized: "Protocols it speaks")) {
                        ProtocolIdListEditor(
                            session: session,
                            ids: $protocols,
                            onPick: { pickingProtocols = true }
                        )
                    }

                    field(String(localized: "Services it talks to")) {
                        SidListEditor(session: session, ids: $serviceIds)
                    }

                    field(String(localized: "Waiters")) {
                        VStack(alignment: .leading, spacing: 6) {
                            if waiters.isEmpty {
                                Text("Nobody — the owner is the only contact for this app.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            } else {
                                ForEach(waiters, id: \.self) { fid in
                                    HStack(spacing: 6) {
                                        FidAvatarView(fid: fid, size: 20)
                                        CopyableText(
                                            display: names[fid] ?? fid.elidingMiddle(head: 8, tail: 8),
                                            copy: fid,
                                            font: .system(.caption, design: .monospaced)
                                        )
                                        Button {
                                            waiters.removeAll { $0 == fid }
                                        } label: {
                                            Image(systemName: "xmark.circle.fill")
                                                .foregroundStyle(.secondary)
                                        }
                                        .buttonStyle(.plain)
                                        Spacer()
                                    }
                                }
                            }
                            Button {
                                pick = .many(
                                    title: String(localized: "Add waiters"),
                                    subtitle: String(localized: "They are listed as serving this app. A waiter is not a co-owner — only you can carve against the record."),
                                    excluded: Set(waiters)
                                )
                            } label: {
                                Label("Add waiters", systemImage: "person.badge.plus")
                            }
                            .controlSize(.regular)
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }

            if let error {
                CopyableText(error, font: .caption).foregroundStyle(.red)
            }

            if !session.canSign {
                CopyableText(String(localized: "This identity is watch-only, so it cannot sign a carve. You can still save a draft and publish it later from an identity that holds the key."))
                    .font(.caption)
                    .foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }

            if let review {
                ReleaseReviewButtons(
                    canCarve: !trimmedName.isEmpty && remaining >= 0,
                    stop: { review.decide(.stop) },
                    skip: { review.decide(.skip) },
                    carve: { review.decide(.carve(reviewed(review.original))) }
                )
            } else {
            HStack {
                Button("Cancel") { onDone(.cancelled) }
                Spacer()
                if busy {
                    ProgressView().controlSize(.small)
                    if let progressNote {
                        Text(progressNote).font(.caption).foregroundStyle(.secondary)
                    }
                }
                if !target.isUpdate {
                    // An on-chain record has no draft to fall back to:
                    // saving a "draft" of something already published
                    // would make a second row claiming to be the same
                    // record.
                    Button(target.app == nil ? "Save draft" : "Save changes") { saveDraft() }
                        .disabled(busy || trimmedName.isEmpty)
                }
                Button(target.isUpdate ? "Update on chain" : "Publish on chain") {
                    Task { await carve() }
                }
                .keyboardShortcut(.defaultAction)
                .disabled(!canCarve)
            }
            }
        }
        .padding(20)
        .frame(width: 640)
        .frame(minHeight: 500, maxHeight: 780)
        .sheet(item: $pick) { request in
            FidPickerSheet(session: session, request: request) { picked in
                for p in picked where !waiters.contains(p.fid) {
                    waiters.append(p.fid)
                    if let cid = p.cid, !cid.isEmpty { names[p.fid] = cid }
                }
                pick = nil
            } onCancel: { pick = nil }
        }
        .sheet(isPresented: $pickingProtocols) {
            ProtocolPickerSheet(session: session, excluded: Set(protocols)) { picked in
                pickingProtocols = false
                for id in picked where !protocols.contains(id) {
                    protocols.append(id)
                }
            } onCancel: { pickingProtocols = false }
        }
        .sheet(isPresented: $pickingCodes) {
            CodePickerSheet(session: session, excluded: Set(codes)) { picked in
                pickingCodes = false
                for id in picked where !codes.contains(id) {
                    codes.append(id)
                }
            } onCancel: { pickingCodes = false }
        }
    }

    /// Persist the draft, and return it.
    ///
    /// **Editing moves the row's key.** A draft's id is a digest of the
    /// payload it will carve, so changing a field changes the id — that
    /// is what makes an unchanged draft's id stable across a reload. The
    /// old key is therefore deleted rather than updated in place;
    /// `addedAt` is carried over so "when did I start this" survives the
    /// move.
    @discardableResult
    private func persistDraft() throws -> AppRecord {
        var draft = AppRecord.createLocal(
            stdName: trimmedName,
            localNames: localNames,
            types: types.isEmpty ? nil : types,
            desc: clean(desc),
            ver: clean(ver),
            home: home,
            downloads: carvableDownloads.isEmpty ? nil : carvableDownloads,
            waiters: waiters.isEmpty ? nil : waiters,
            protocols: protocols.isEmpty ? nil : protocols,
            codes: codes.isEmpty ? nil : codes,
            services: serviceIds.isEmpty ? nil : serviceIds,
            owner: session.liveFid
        )
        if case .draft(let editing) = target {
            draft.addedAt = editing.addedAt
            if editing.id != draft.id {
                try session.apps.removeDraft(id: editing.id)
            }
        }
        try session.apps.upsertDraft(draft)
        return draft
    }

    private func saveDraft() {
        error = nil
        do {
            try persistDraft()
            onDone(.draft)
        } catch {
            self.error = String(localized: "Couldn't save the draft: \(String(describing: error))")
        }
    }

    /// The reviewed carve: the locked fields as offered, the rest as edited.
    private func reviewed(_ original: AppCarve) -> AppCarve {
        var c = original
        c.localNames = localNames
        c.types = types.isEmpty ? nil : types
        c.desc = clean(desc)
        c.home = home
        c.waiters = waiters.isEmpty ? nil : waiters
        c.protocols = protocols.isEmpty ? nil : protocols
        c.codes = codes.isEmpty ? nil : codes
        c.services = serviceIds.isEmpty ? nil : serviceIds
        return c
    }

    private func carve() async {
        busy = true
        defer { busy = false; progressNote = nil }
        error = nil
        do {
            // Every build this Mac holds goes to DISK before the carve,
            // so a reader can fetch it by digest even without a link,
            // and a DISK that cannot be reached fails while it is free.
            let digests = carvableDownloads.compactMap(\.did)
            for (n, digest) in digests.enumerated() {
                progressNote = digests.count == 1
                    ? String(localized: "Uploading the build to DISK…")
                    : String(localized: "Uploading build \(String(n + 1)) of \(String(digests.count)) to DISK…")
                try await session.publishBody.ensureOnDisk(did: digest)
            }
            progressNote = String(localized: "Carving the record…")
            if case .update(let app) = target {
                let txid = try await session.carveAppUpdateOnChain(
                    aid: app.id,
                    stdName: trimmedName,
                    localNames: localNames,
                    types: types.isEmpty ? nil : types,
                    desc: clean(desc),
                    ver: clean(ver),
                    home: home,
                    downloads: carvableDownloads.isEmpty ? nil : carvableDownloads,
                    waiters: waiters.isEmpty ? nil : waiters,
                    protocols: protocols.isEmpty ? nil : protocols,
                    codes: codes.isEmpty ? nil : codes,
                    services: serviceIds.isEmpty ? nil : serviceIds
                )
                onDone(.updated(txid))
                return
            }
            // Write the edits down before spending anything. The carve
            // rekeys the stored draft to the txid, so the stored row has
            // to be the one being carved — and if the broadcast fails,
            // the user's edits are on disk rather than lost with the
            // sheet.
            var draftId: String?
            if case .draft = target { draftId = try persistDraft().id }
            let app = try await session.carveAppPublishOnChain(
                stdName: trimmedName,
                localNames: localNames,
                types: types.isEmpty ? nil : types,
                desc: clean(desc),
                ver: clean(ver),
                home: home,
                downloads: carvableDownloads.isEmpty ? nil : carvableDownloads,
                waiters: waiters.isEmpty ? nil : waiters,
                protocols: protocols.isEmpty ? nil : protocols,
                codes: codes.isEmpty ? nil : codes,
                services: serviceIds.isEmpty ? nil : serviceIds,
                draftId: draftId
            )
            onDone(.published(app))
        } catch {
            self.error = target.isUpdate
                ? String(localized: "Couldn't update: \(String(describing: error))")
                : String(localized: "Couldn't publish: \(String(describing: error))")
        }
    }

    private func clean(_ s: String) -> String? {
        let t = s.trimmingCharacters(in: .whitespacesAndNewlines)
        return t.isEmpty ? nil : t
    }

    @ViewBuilder
    private func field(_ label: String, @ViewBuilder value: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label).font(.caption).foregroundStyle(.secondary)
            value()
        }
    }
}

// MARK: - downloads

/// One row per platform build: OS, link, digest.
///
/// **The field Android does not have.** Both its activities pass `null`
/// where downloads go, so an app published from there cannot say where
/// to get it, and an app *updated* from there loses the links somebody
/// else carved (**Android issue C23**). This is the whole of what makes
/// the record useful, so it gets a proper editor rather than a text
/// field.
///
/// **The digest is the part worth insisting on.** A link alone asks the
/// reader to trust whatever the host serves today; the digest is what
/// turns the record into a check on the download. Nothing enforces it —
/// the reader has to do the hashing — but the claim is signed and
/// permanent, so a substituted binary is provably not the one that was
/// registered. A row without one still carves; it just says less, and
/// the editor says so.
struct DownloadsEditor: View {
    let session: ActiveSession
    @Binding var downloads: [AppRecord.Download]

    @Environment(\.isEnabled) private var isEnabled
    @State private var targeted = false

    /// Platforms worth one click. Free text underneath, because the OS
    /// string is the publisher's and the chain does not police it.
    private static let commonOS = ["macos", "windows", "linux", "android", "ios"]

    /// The platform a build file is most likely for, from its extension.
    /// A guess the user can overwrite — the OS string is theirs.
    static func guessOS(for url: URL) -> String? {
        switch url.pathExtension.lowercased() {
        case "dmg", "pkg": return "macos"
        case "apk", "aab": return "android"
        case "exe", "msi", "msix", "appx": return "windows"
        case "deb", "rpm", "appimage", "snap", "flatpak": return "linux"
        case "ipa": return "ios"
        default: return nil
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if downloads.isEmpty {
                CopyableText(String(localized: "None — nobody reading this record will know where to get the app. Drop a build here to add it."))
                    .font(.caption)
                    .foregroundStyle(.orange)
            }

            // Rows by position: a row's model id is its content, which
            // changes with every keystroke and every dropped file.
            ForEach(downloads.indices, id: \.self) { i in
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 6) {
                        TextField("os", text: Binding(
                            get: { downloads[safe: i]?.os ?? "" },
                            set: { if downloads.indices.contains(i) { downloads[i].os = $0.isEmpty ? nil : $0 } }
                        ))
                        .fieldInputStyle()
                        .frame(width: 90)

                        TextField("https://… where to download it — optional once the build is on DISK", text: Binding(
                            get: { downloads[safe: i]?.link ?? "" },
                            set: { if downloads.indices.contains(i) { downloads[i].link = $0.isEmpty ? nil : $0 } }
                        ))
                        .fieldInputStyle()

                        Button {
                            if downloads.indices.contains(i) { downloads.remove(at: i) }
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                    }
                    DidFileField(
                        session: session,
                        did: Binding(
                            get: { downloads[safe: i]?.did ?? "" },
                            set: { if downloads.indices.contains(i) { downloads[i].did = $0.isEmpty ? nil : $0 } }
                        ),
                        placeholder: String(localized: "digest of that file — what a reader checks it against"),
                        locked: !isEnabled,
                        monospacedFont: .system(.caption, design: .monospaced),
                        onFile: { url in
                            guard downloads.indices.contains(i),
                                  (downloads[i].os ?? "").isEmpty,
                                  let os = Self.guessOS(for: url) else { return }
                            downloads[i].os = os
                        }
                    )
                    if let row = downloads[safe: i], (row.did ?? "").trimmingCharacters(in: .whitespaces).isEmpty,
                       !(row.link ?? "").trimmingCharacters(in: .whitespaces).isEmpty {
                        CopyableText(String(localized: "no digest — the link is unverifiable"))
                            .font(.caption2)
                            .foregroundStyle(.orange)
                    }
                }
                .padding(.bottom, 2)
            }

            HStack(spacing: 6) {
                Menu("Add a build") {
                    ForEach(Self.commonOS, id: \.self) { os in
                        Button(os) { downloads.append(AppRecord.Download(os: os)) }
                    }
                    Divider()
                    Button("Other…") { downloads.append(AppRecord.Download()) }
                }
                .fixedSize()
                Spacer()
            }
        }
        // A file dropped on the editor, not on a row's digest, is a new
        // build: a row with its platform guessed, whose digest field
        // takes the file as if it had been dropped there.
        .onDrop(of: [.fileURL], isTargeted: $targeted) { providers in
            guard isEnabled, !providers.isEmpty else { return false }
            Task {
                for provider in providers {
                    guard let url = try? await provider.loadFileURL() else { continue }
                    await addBuild(url)
                }
            }
            return true
        }
        .overlay {
            if targeted && isEnabled {
                RoundedRectangle(cornerRadius: 8)
                    .strokeBorder(Color.accentColor, style: StrokeStyle(lineWidth: 2, dash: [6]))
                    .overlay {
                        Label("Drop to add a build", systemImage: "plus.square.on.square")
                            .font(.headline)
                            .padding(.horizontal, 14)
                            .padding(.vertical, 8)
                            .background(.regularMaterial, in: Capsule())
                    }
                    .padding(-4)
                    .allowsHitTesting(false)
            }
        }
    }

    /// Hash `url` and add it as a build. Hashing is the slow part, so
    /// the row appears when its digest is known.
    @MainActor
    private func addBuild(_ url: URL) async {
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDir), !isDir.boolValue else { return }
        let body = session.publishBody
        guard let digest = try? await Task.detached(operation: { try body.storeFileLocally(at: url) }).value
        else { return }
        if let i = downloads.firstIndex(where: { ($0.did ?? "").lowercased() == digest }) {
            if (downloads[i].os ?? "").isEmpty { downloads[i].os = Self.guessOS(for: url) }
            return
        }
        // Fill an empty row the user already added for this platform.
        let os = Self.guessOS(for: url)
        if let i = downloads.firstIndex(where: { ($0.did ?? "").isEmpty && ($0.link ?? "").isEmpty && (os == nil || $0.os == os) }) {
            downloads[i].did = digest
            if (downloads[i].os ?? "").isEmpty { downloads[i].os = os }
        } else {
            downloads.append(AppRecord.Download(os: os, did: digest))
        }
    }
}

// MARK: - detail

/// Every field of one app record, untruncated and copyable — the Mac
/// analogue of Android's app detail card, plus the downloads it never
/// showed.
struct AppDetailSheet: View {
    let session: ActiveSession
    let app: AppRecord
    let name: (String) -> String?
    let onClose: () -> Void

    /// Set while the rating composer is up.
    @State private var rating = false

    /// record id → name, resolved so the code, protocol and service
    /// lists read as words rather than sixty-four hex characters each.
    @State private var linkedNames: [String: String] = [:]

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 8) {
                Text(app.displayName)
                    .font(.title3.bold())
                    .lineLimit(2)
                    .truncationMode(.middle)
                Spacer()
                stateChip
            }

            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    if let desc = app.desc, !desc.isEmpty {
                        field(String(localized: "Description")) {
                            CopyableText(desc, font: .body)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }

                    HStack(alignment: .top, spacing: 24) {
                        if let ver = app.ver, !ver.isEmpty {
                            field(String(localized: "Version")) { Text(ver).font(.caption) }
                        }
                        if let types = app.types, !types.isEmpty {
                            field(String(localized: "Types")) {
                                Text(types.joined(separator: ", ")).font(.caption)
                            }
                        }
                    }

                    if let downloads = app.downloads, !downloads.isEmpty {
                        field(String(localized: "Downloads")) {
                            VStack(alignment: .leading, spacing: 8) {
                                ForEach(downloads) { d in
                                    VStack(alignment: .leading, spacing: 2) {
                                        HStack(spacing: 6) {
                                            Image(systemName: "arrow.down.circle")
                                                .foregroundStyle(.secondary)
                                            if let os = d.os, !os.isEmpty {
                                                Text(os).font(.caption.bold())
                                            }
                                            if let link = d.link, !link.isEmpty {
                                                CopyableText(
                                                    link,
                                                    font: .system(.caption, design: .monospaced)
                                                )
                                                .foregroundStyle(.blue)
                                                .lineLimit(1)
                                                .truncationMode(.middle)
                                            }
                                        }
                                        if let did = d.did, !did.isEmpty {
                                            HStack(spacing: 6) {
                                                Text("digest")
                                                    .font(.caption2)
                                                    .foregroundStyle(.tertiary)
                                                CopyableText.elidingMiddle(
                                                    did, head: 10, tail: 10,
                                                    font: .system(.caption2, design: .monospaced)
                                                )
                                                .foregroundStyle(.secondary)
                                            }
                                        } else {
                                            CopyableText(String(localized: "No digest — nothing to check the download against."))
                                                .font(.caption2)
                                                .foregroundStyle(.orange)
                                        }
                                    }
                                }
                                Text("Check the file you download against the digest yourself. The chain records the claim and signs it; it cannot verify what a host serves.")
                                    .font(.caption2)
                                    .foregroundStyle(.tertiary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                    }

                    field(String(localized: "Owner")) { fidValue(app.owner) }

                    if let home = app.home, !home.isEmpty {
                        field(String(localized: "Where to read about it")) {
                            VStack(alignment: .leading, spacing: 4) {
                                ForEach(home.sorted(by: { $0.key < $1.key }), id: \.key) { key, value in
                                    HStack(spacing: 6) {
                                        Text(key).font(.caption).foregroundStyle(.secondary)
                                        CopyableText(value, font: .system(.caption, design: .monospaced))
                                    }
                                }
                            }
                        }
                    }

                    if let localNames = app.localNames, !localNames.isEmpty {
                        field(String(localized: "Local names")) {
                            VStack(alignment: .leading, spacing: 3) {
                                ForEach(localNames.sorted(by: { $0.key < $1.key }), id: \.key) { key, value in
                                    HStack(spacing: 6) {
                                        Text(key).font(.caption2).foregroundStyle(.tertiary)
                                        Text(value).font(.caption)
                                    }
                                }
                            }
                        }
                    }

                    linkedList(String(localized: "Code it is built from"), app.codes,
                               symbol: "chevron.left.forwardslash.chevron.right")
                    linkedList(String(localized: "Protocols it speaks"), app.protocols, symbol: "doc.text")
                    linkedList(String(localized: "Services it talks to"), app.services, symbol: "server.rack")

                    if let waiters = app.waiters, !waiters.isEmpty {
                        field(String(localized: "Waiters")) {
                            VStack(alignment: .leading, spacing: 5) {
                                ForEach(waiters, id: \.self) { fid in
                                    fidValue(fid)
                                }
                            }
                        }
                    }

                    if app.isClosed, let statement = app.closeStatement, !statement.isEmpty {
                        field(String(localized: "Closing statement")) {
                            CopyableText(statement, font: .caption)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }

                    HStack(spacing: 24) {
                        field(String(localized: "Rating")) {
                            RatingSummaryView(tRate: app.tRate, tCdd: app.tCdd)
                        }
                    }

                    // The mean above is the whole of what the record
                    // knows about its own standing; who said it, how
                    // much they staked and why lives only in the
                    // history index.
                    RatingHistoryView(
                        session: session,
                        kind: .app,
                        subjectId: app.id,
                        name: name
                    )

                    field(String(localized: "App ID")) {
                        CopyableText.elidingMiddle(
                            app.id, head: 12, tail: 12,
                            font: .system(.caption, design: .monospaced)
                        )
                    }

                    if let txid = app.lastTxId, !txid.isEmpty, txid != app.id {
                        field(String(localized: "Last transaction")) {
                            CopyableText.elidingMiddle(
                                txid, head: 12, tail: 12,
                                font: .system(.caption, design: .monospaced)
                            )
                        }
                    }

                    HStack(spacing: 24) {
                        if let t = app.birthTime {
                            field(String(localized: "Published")) {
                                Text(Date(timeIntervalSince1970: TimeInterval(t)),
                                     format: .dateTime.year().month().day().hour().minute())
                                    .font(.caption)
                            }
                        }
                        if let t = app.lastTime {
                            field(String(localized: "Last change")) {
                                Text(Date(timeIntervalSince1970: TimeInterval(t)),
                                     format: .dateTime.year().month().day().hour().minute())
                                    .font(.caption)
                            }
                        }
                        if let h = app.lastHeight, h != AppsStore.unconfirmedHeight {
                            field(String(localized: "Height")) {
                                Text("\(h)").font(.caption.monospacedDigit())
                            }
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }

            HStack {
                Button {
                    rating = true
                } label: {
                    Label("Rate", systemImage: "star")
                }
                .disabled(!canRate)
                .help(rateHelp)
                // FEIP22: remarks anchor on the record's publish txid, which updates keep.
                if app.onChain != false && !app.id.isEmpty {
                    RemarksButton(session: session, targetId: app.id, title: app.displayName, name: name)
                }
                Spacer()
                Button("Done", action: onClose)
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 560)
        // This sheet draws FIDs of its own, and a sheet cannot present
        // another sheet through the window's host — so it installs one.
        // See ``View/fidDetailsHost(session:)``.
        .fidDetailsHost(session: session)
        .sheet(isPresented: $rating) {
            RateRecordSheet(
                session: session,
                kind: .app,
                subjectId: app.id,
                title: app.displayName,
                owner: app.owner,
                currentRate: app.tRate,
                currentCdd: app.tCdd,
                onDone: { _ in rating = false },
                onCancel: { rating = false }
            )
        }
        .frame(minHeight: 380, maxHeight: 700)
        .task { await resolveLinked() }
    }

    @ViewBuilder
    private func linkedList(_ label: String, _ ids: [String]?, symbol: String) -> some View {
        if let ids, !ids.isEmpty {
            field(label) {
                VStack(alignment: .leading, spacing: 5) {
                    ForEach(ids, id: \.self) { id in
                        HStack(spacing: 6) {
                            Image(systemName: symbol).foregroundStyle(.secondary)
                            if let n = linkedNames[id], !n.isEmpty {
                                Text(n).font(.caption)
                            }
                            CopyableText.elidingMiddle(
                                id, head: 10, tail: 10,
                                font: .system(.caption2, design: .monospaced)
                            )
                            .foregroundStyle(.secondary)
                        }
                    }
                }
            }
        }
    }

    /// Three registries, one for each id list. Best-effort: an id no
    /// registry has heard of keeps its hex, which is itself worth seeing
    /// — it usually means the id is wrong.
    private func resolveLinked() async {
        if let codes = app.codes, !codes.isEmpty,
           let found = try? await session.codeService.fetchCodesByIds(codes) {
            for (id, code) in found { linkedNames[id] = code.displayName }
        }
        if let protocols = app.protocols, !protocols.isEmpty,
           let found = try? await session.protocolService.fetchProtocolsByIds(protocols) {
            for (id, spec) in found { linkedNames[id] = spec.displayName }
        }
        if let services = app.services, !services.isEmpty,
           let found = try? await session.serviceRegistry.fetchServicesByIds(services) {
            for (id, s) in found { linkedNames[id] = s.displayName }
        }
    }

    @ViewBuilder
    private var stateChip: some View {
        switch app.state {
        case .closed:    chip(String(localized: "Closed"), color: .red)
        case .stopped:   chip(String(localized: "Stopped"), color: .orange)
        case .draft:     chip(String(localized: "Draft"), color: .gray)
        case .broadcast: chip(String(localized: "Broadcast, unconfirmed"), color: .orange)
        case .live:      chip(String(localized: "In force"), color: .blue)
        }
    }

    /// Thin wrapper over the shared ``FidValue`` so the sheet keeps
    /// supplying its own resolved-name map.
    private func fidValue(_ fid: String?) -> some View {
        FidValue(fid, name: fid.flatMap(name))
    }

    @ViewBuilder
    private func field(_ label: String, @ViewBuilder value: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label).font(.caption).foregroundStyle(.secondary)
            value()
        }
    }

    /// The app's own owner may not rate it — every one of the ten
    /// parsers discards such a carve after the fee is spent — and an
    /// unconfirmed record has no id to name.
    private var canRate: Bool {
        // The owner may open the Rate sheet too: it refuses their own rating
        // but keeps its Records, the same rule as Android.
        !app.id.isEmpty
    }

    private var rateHelp: String {
        if app.id.isEmpty {
            return String(localized: "This app has no on-chain id yet.")
        }
        if app.owner == session.liveFid {
            return String(localized: "You own this app, and the protocol ignores a rating from its own owner.")
        }
        return String(localized: "Rate this app 0–5, weighted by the coin-days you spend.")
    }

    private func chip(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.caption2.bold())
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(Capsule().fill(color.opacity(0.15)))
            .foregroundStyle(color)
    }
}

// MARK: - close

/// Retire app records permanently, with a reason — the Mac port of
/// Android's `CloseAppActivity`.
///
/// A sheet rather than an alert because closing takes a statement, and
/// because it is the one op in this pane that nothing undoes — the user
/// should see which records they picked, and be told plainly that
/// Recover does not apply, before the carve goes out.
struct CloseAppSheet: View {
    let session: ActiveSession
    let apps: [AppRecord]
    let onDone: (String?) -> Void

    @State private var statement = ""
    @State private var busy = false
    @State private var error: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(apps.count == 1 ? "Close this app" : "Close \(apps.count) apps")
                .font(.title3.bold())

            VStack(alignment: .leading, spacing: 4) {
                ForEach(apps) { app in
                    HStack(spacing: 6) {
                        Image(systemName: "app.badge")
                            .foregroundStyle(.secondary)
                        Text(app.displayName)
                            .font(.body)
                            .lineLimit(1)
                            .truncationMode(.middle)
                        if let ver = app.ver, !ver.isEmpty {
                            Text("v\(ver)").font(.caption).foregroundStyle(.tertiary)
                        }
                        Spacer()
                    }
                }
            }

            CopyableLabel(String(localized: "Closing is permanent. The record stays on the chain and stays readable, flagged closed, but there is no op that reopens it — Recover only undoes a Stop."), systemImage: "exclamationmark.triangle")
                .font(.caption)
                .foregroundStyle(.orange)
                .fixedSize(horizontal: false, vertical: true)

            Text("It does not uninstall anything. Copies people already have keep working, and the download links keep resolving until whoever hosts them takes them down.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            VStack(alignment: .leading, spacing: 4) {
                Text("Closing statement").font(.caption).foregroundStyle(.secondary)
                TextField("why, or which app replaces it — optional", text: $statement)
                    .fieldInputStyle()
                Text("The last thing you will ever be able to say about this app on chain, and the only place to name its successor.")
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
            }

            Text("One carve for all \(apps.count) — one miner fee, and it pays nobody.")
                .font(.caption)
                .foregroundStyle(.tertiary)

            if let error {
                CopyableText(error, font: .caption).foregroundStyle(.red)
            }

            HStack {
                Button("Cancel") { onDone(nil) }
                Spacer()
                if busy { ProgressView().controlSize(.small) }
                Button("Close permanently", role: .destructive) { Task { await close() } }
                    .keyboardShortcut(.defaultAction)
                    .disabled(busy || apps.isEmpty || !session.canSign)
            }
        }
        .padding(20)
        .frame(width: 500)
    }

    private func close() async {
        busy = true
        defer { busy = false }
        error = nil
        do {
            let txid = try await session.carveAppCloseOnChain(
                aids: apps.map(\.id),
                closeStatement: statement.trimmingCharacters(in: .whitespacesAndNewlines)
            )
            onDone(txid)
        } catch {
            self.error = String(localized: "Couldn't close: \(String(describing: error))")
        }
    }
}

private extension Array {
    subscript(safe index: Int) -> Element? {
        indices.contains(index) ? self[index] : nil
    }
}
