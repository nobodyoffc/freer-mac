import Foundation
import FCCore

/// The side effects a run needs. ``SessionReleaseBackend`` is the real one.
public protocol ReleaseSyncBackend: Sendable {
    /// Puts the file on DISK permanently, as a HAT in the main FID's Files.
    /// `progress` gets the bytes sent and the total while it uploads; a
    /// file already on DISK returns without any.
    func storeOnDisk(_ file: URL, name: String,
                     progress: @escaping @Sendable (_ sent: Int64, _ total: Int64) -> Void) async throws
    /// Uploads the file to a GitHub release, replacing a same-named asset.
    func uploadAsset(_ file: URL, repo: String, tag: String) async throws
    func carveProtocol(_ fields: ProtocolCarve) async throws -> String
    func carveCode(_ fields: CodeCarve) async throws -> String
    func carveApp(_ fields: AppCarve) async throws -> String
    func carveWork(_ fields: WorkCarve) async throws -> String
    /// Where a file put on DISK can be fetched, as `locas` entries.
    func diskLocas(did: String) async -> [String]
    /// Whether the record `id` has absorbed the carve `txid` on chain.
    func isConfirmed(kind: ReleaseEntityKind, id: String, txid: String) async throws -> Bool
}

/// One carve, as it will go out, offered for review before anything is
/// written, uploaded or signed.
public enum ReleaseDraft: Sendable, Equatable {
    case `protocol`(ProtocolCarve)
    case code(CodeCarve)
    case app(AppCarve)
    case work(WorkCarve)
}

/// Shows each carve to the user before it goes out.
public protocol ReleaseReviewer: Sendable {
    /// The fields to carve (possibly edited), or nil to skip this one.
    /// Throws `CancellationError` to stop the run.
    func review(_ draft: ReleaseDraft) async throws -> ReleaseDraft?
}

public enum ReleaseEntityKind: String, Codable, Sendable {
    case `protocol`, code, app
    case text, image, sound, video
}

/// The fields of one carve, ids resolved. `targetId` nil means publish.
public struct ProtocolCarve: Equatable, Sendable {
    public var targetId: String?
    public var name: String, type: String, sn: String, ver: String, did: String
    public var desc: String?, lang: String?
    public var home: [String: String]?
    public var preDid: String?
    public var waiters: [String]?

    public func json() throws -> String {
        if let targetId {
            return try ProtocolFeip.updateCarve(pid: targetId, sn: sn, name: name, type: type, ver: ver, did: did,
                                                desc: desc, lang: lang, home: home, preDid: preDid, waiters: waiters)
        }
        return try ProtocolFeip.publishCarve(sn: sn, name: name, type: type, ver: ver, did: did,
                                             desc: desc, lang: lang, home: home, preDid: preDid, waiters: waiters)
    }
}

public struct CodeCarve: Equatable, Sendable {
    public var targetId: String?
    public var name: String, ver: String, did: String
    public var desc: String?
    public var langs: [String]?
    public var home: [String: String]?
    public var protocols: [String]?
    public var waiters: [String]?

    public func json() throws -> String {
        if let targetId {
            return try CodeFeip.updateCarve(codeId: targetId, name: name, ver: ver, did: did, desc: desc,
                                            langs: langs, home: home, protocols: protocols, waiters: waiters)
        }
        return try CodeFeip.publishCarve(name: name, ver: ver, did: did, desc: desc,
                                         langs: langs, home: home, protocols: protocols, waiters: waiters)
    }
}

public struct AppCarve: Equatable, Sendable {
    public var targetId: String?
    public var stdName: String, ver: String
    public var localNames: [String: String]?
    public var types: [String]?
    public var desc: String?
    public var home: [String: String]?
    public var downloads: [AppRecord.Download]
    public var waiters: [String]?
    public var protocols: [String]?
    public var codes: [String]?
    public var services: [String]?

    public func json() throws -> String {
        if let targetId {
            return try AppFeip.updateCarve(aid: targetId, stdName: stdName, localNames: localNames, types: types,
                                           desc: desc, ver: ver, home: home, downloads: downloads, waiters: waiters,
                                           protocols: protocols, codes: codes, services: services)
        }
        return try AppFeip.publishCarve(stdName: stdName, localNames: localNames, types: types, desc: desc,
                                        ver: ver, home: home, downloads: downloads, waiters: waiters,
                                        protocols: protocols, codes: codes, services: services)
    }
}

/// Builds the carve for each plan item. With `ids` nil, ids that do not
/// exist yet are stood in for by 64-character placeholders, so the size
/// check sees the real length.
public enum ReleaseCarves {
    static let placeholderId = String(repeating: "0", count: 64)

    static func resolve(_ ref: IdRef, _ ids: [IdRef: String]?) -> String? {
        if let id = ref.knownId { return id }
        guard let ids else { return placeholderId }
        return ids[ref]
    }

    public static func protocolCarve(_ item: ProtocolPlanItem) throws -> ProtocolCarve {
        let doc = item.doc, record = item.record
        var carve = ProtocolCarve(
            targetId: item.action.targetId, name: doc.name, type: doc.type, sn: doc.sn, ver: doc.ver,
            did: item.carveDid, desc: item.desc, lang: doc.lang, home: item.home,
            // An update replaces the whole record: carry over what the
            // document does not say.
            preDid: record?.prePid, waiters: record?.waiters
        )
        carve.desc = try fitDesc(carve.desc) { d in var c = carve; c.desc = d; return try c.json() }
        return carve
    }

    public static func codeCarve(_ item: CodePlanItem, ids: [IdRef: String]?) throws -> CodeCarve {
        let protocols = try item.protocols.map { ref -> String in
            guard let id = resolve(ref, ids) else { throw RunFailure.unresolved(ref.description) }
            return id
        }
        var carve = CodeCarve(
            targetId: item.action.targetId, name: item.local.entry.name, ver: item.local.tag, did: item.local.did,
            desc: item.desc, langs: item.local.entry.langs, home: item.home,
            protocols: protocols.isEmpty ? nil : protocols, waiters: item.record?.waiters
        )
        carve.desc = try fitDesc(carve.desc) { d in var c = carve; c.desc = d; return try c.json() }
        return carve
    }

    public static func appCarve(_ item: AppPlanItem, ids: [IdRef: String]?) throws -> AppCarve {
        func resolved(_ refs: [IdRef]) throws -> [String]? {
            let out = try refs.map { ref -> String in
                guard let id = resolve(ref, ids) else { throw RunFailure.unresolved(ref.description) }
                return id
            }
            return out.isEmpty ? nil : out
        }
        let local = item.local, record = item.record
        var carve = AppCarve(
            targetId: item.action.targetId, stdName: local.entry.stdName, ver: local.tag,
            localNames: local.entry.localNames ?? record?.localNames, types: local.entry.types,
            desc: item.desc, home: item.home,
            downloads: [AppRecord.Download(os: local.entry.os, link: local.asset.url, did: local.did)],
            waiters: record?.waiters, protocols: try resolved(item.protocols), codes: try resolved(item.codes),
            services: record?.services
        )
        carve.desc = try fitDesc(carve.desc) { d in var c = carve; c.desc = d; return try c.json() }
        return carve
    }

    /// The longest prefix of `desc` (cut at a word, ending in "…") with
    /// which `build` fits the OP_RETURN; `build`'s own error if even no
    /// description is too big.
    static func fitDesc(_ desc: String?, _ build: (String?) throws -> String) throws -> String? {
        guard let desc, !desc.isEmpty else { _ = try build(nil); return nil }
        if (try? build(desc)) != nil { return desc }
        _ = try build(nil)
        let chars = Array(desc)
        var lo = 0, hi = chars.count
        while lo < hi {
            let mid = (lo + hi + 1) / 2
            if (try? build(clip(chars, mid))) != nil { lo = mid } else { hi = mid - 1 }
        }
        return lo == 0 ? nil : clip(chars, lo)
    }

    static func clip(_ chars: [Character], _ n: Int) -> String {
        var s = String(chars.prefix(max(0, n - 1)))
        if let space = s.lastIndex(of: " "), s.distance(from: space, to: s.endIndex) < 40 {
            s = String(s[..<space])
        }
        return s + "…"
    }
}

public enum RunFailure: Error, CustomStringConvertible, Equatable {
    case unresolved(String)
    case didChanged(String)

    case noFile(String)

    public var description: String {
        switch self {
        case .unresolved(let what): return String(localized: "\(what) has no id: its own carve did not go out")
        case .didChanged(let file): return String(localized: "\(file) changed after the scan; scan again")
        case .noFile(let name): return String(localized: "\(name) was not downloaded, so it cannot go onto DISK; scan again")
        }
    }
}

/// What a run has carved, kept on disk so an interrupted run resumes
/// without carving anything twice.
public struct ReleaseRunLog: Codable, Equatable, Sendable {
    public struct Entry: Codable, Equatable, Sendable {
        public var kind: ReleaseEntityKind
        /// The entity's id after this carve: the txid for a publish.
        public var id: String
        public var txid: String
        public var did: String
        public var at: Date
    }
    /// Keyed by ``ReleasePlanner`` choice keys (`protocol:FEIP1`, …).
    public var entries: [String: Entry] = [:]

    public init() {}

    public static func load(_ url: URL) -> ReleaseRunLog {
        (try? JSONDecoder().decode(ReleaseRunLog.self, from: Data(contentsOf: url))) ?? ReleaseRunLog()
    }

    /// Forgets one carve, so the entity can be carved again: for a
    /// broadcast that never confirmed.
    public static func forget(_ key: String, at url: URL) throws {
        var log = load(url)
        log.entries[key] = nil
        try log.save(url)
    }

    public func save(_ url: URL) throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try encoder.encode(self).write(to: url, options: .atomic)
    }
}

/// The FID that signs a run is no longer the live one: the rest would be
/// signed by another identity, so the run stops.
public struct ReleaseSignerChanged: Error, CustomStringConvertible {
    public let signer: String
    public let live: String

    public init(signer: String, live: String) {
        self.signer = signer
        self.live = live
    }

    public var description: String {
        String(localized: "the live FID changed from \(signer) to \(live), so nothing more is carved; switch back and carve again")
    }
}

/// A file on its way to DISK or to a GitHub release, for a progress bar.
/// Kept out of ``ReleaseRunEvent``: it comes many times a second.
public enum ReleaseTransfer: Sendable, Equatable {
    case diskStarted(key: String, name: String, bytes: Int64?)
    case diskSent(Int64, of: Int64)
    case diskFinished(key: String)
    /// `gh` says nothing until it is done.
    case githubStarted(key: String, name: String)
    case githubFinished(key: String)
}

public enum ReleaseRunEvent: Sendable, Equatable {
    case step(key: String, String)
    case carved(key: String, txid: String)
    case skipped(key: String, String)
    case failed(key: String, String)
    case waiting(unconfirmed: Int)
    /// The server could not say whether carves confirmed: the run waits on
    /// and retries, but it may never go on until the server is fixed.
    case confirmCheckFailed(String)
    case pidWritten(file: String)
    /// A root's member list was refreshed in its document.
    case membersWritten(file: String)
    /// A member went out and its root did not, so the root on chain is out
    /// of date until it is carved.
    case rootOutdated(root: String)
    /// Review edits written back to a repo's manifest.
    case manifestUpdated(file: String)
    /// A file that was not put on DISK, and why.
    case offDisk(key: String, file: String, String)
}

struct ReviewSkipped: Error {}

/// Carries out a plan: protocols (a root that lists its members after
/// them), then codes, then apps.
public struct ReleaseRunner: Sendable {
    public let backend: any ReleaseSyncBackend
    public let logURL: URL
    public var maxUnconfirmed = 20
    public var pollInterval: Duration = .seconds(30)
    /// Asked before each carve; nil carves without asking.
    public var reviewer: (any ReleaseReviewer)?
    /// Fetches a release asset the scan did not download (it took the DID
    /// from GitHub's SHA-256), so it can go onto DISK.
    public var downloader: @Sendable (URL, URL) async throws -> Void = ReleaseScanner.download
    /// Why the files of the repo at this root stay off DISK, or nil to put
    /// them there: the user's "carve only", or a private repo.
    public var offDisk: @Sendable (_ repoRoot: URL) -> String? = { _ in nil }
    /// Files going onto DISK or to GitHub.
    public var transfer: @Sendable (ReleaseTransfer) -> Void = { _ in }

    public init(backend: any ReleaseSyncBackend, logURL: URL) {
        self.backend = backend
        self.logURL = logURL
    }

    struct Pending { let kind: ReleaseEntityKind; let id: String; let txid: String }

    /// Puts a released file on DISK, so apps can fetch it by its DID and
    /// servers syncing from this DISK copy it. A file the scan kept on this
    /// Mac is used as is; else the first of `candidates` (the manifest's
    /// `local` copies) that hashes to `did`; else it is downloaded from
    /// `link`, refused unless it hashes to `did`, and removed once stored.
    func storeReleasedFile(key: String, local: URL?, candidates: [URL] = [], link: String?, name: String, did: String,
                           note: (String) -> Void = { _ in }) async throws {
        if let local {
            try await storeOnDisk(local, name: name, key: key)
            return
        }
        for candidate in candidates {
            guard let hash = try? Hash.doubleSha256(fileAt: candidate),
                  Hex.encode(hash).lowercased() == did.lowercased() else { continue }
            note(String(localized: "using the copy at \(candidate.path)"))
            try await storeOnDisk(candidate, name: name, key: key)
            return
        }
        if !candidates.isEmpty {
            note(String(localized: "no local copy of \(name) matches the release; downloading it"))
        }
        guard let link, let url = URL(string: link) else { throw RunFailure.noFile(name) }
        let folder = logURL.deletingLastPathComponent()
            .appendingPathComponent("disk-uploads", isDirectory: true)
            .appendingPathComponent(did, isDirectory: true)
        let file = folder.appendingPathComponent(name)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        try await downloader(url, file)
        guard Hex.encode(try Hash.doubleSha256(fileAt: file)).lowercased() == did.lowercased() else {
            throw RunFailure.didChanged(name)
        }
        try await storeOnDisk(file, name: name, key: key)
    }

    /// One file onto DISK, reported to ``transfer``.
    func storeOnDisk(_ file: URL, name: String, key: String) async throws {
        transfer(.diskStarted(key: key, name: name, bytes: Self.size(of: file)))
        defer { transfer(.diskFinished(key: key)) }
        let transfer = self.transfer
        try await backend.storeOnDisk(file, name: name) { sent, total in transfer(.diskSent(sent, of: total)) }
    }

    static func size(of file: URL) -> Int64? {
        ((try? FileManager.default.attributesOfItem(atPath: file.path))?[.size] as? NSNumber)?.int64Value
    }

    /// The files a run of `selected` would put on DISK, by item key, with
    /// their sizes where known: what an overall progress bar counts.
    /// Items the log has already carved and repos kept off DISK are left out.
    public func diskFiles(_ plan: ReleasePlan, selected: Set<String>) -> [String: Int64?] {
        let log = ReleaseRunLog.load(logURL)
        var out: [String: Int64?] = [:]
        func add(_ key: String, did: String, root: URL, bytes: Int64?) {
            guard selected.contains(key), log.entries[key]?.did != did, offDisk(root) == nil else { return }
            out[key] = bytes
        }
        for item in plan.protocols where item.action.carves {
            add(ReleasePlanner.choiceKey(protocol: item.doc.ref), did: item.carveDid, root: item.repo,
                bytes: Self.size(of: item.doc.url))
        }
        for item in plan.codes where item.action.carves {
            add(ReleasePlanner.choiceKey(code: item.local.entry.name), did: item.local.did, root: item.repo.root,
                bytes: Int64(item.local.byteCount))
        }
        for item in plan.apps where item.action.carves {
            add(ReleasePlanner.choiceKey(app: item.local.entry.stdName), did: item.local.did, root: item.repo.root,
                bytes: item.local.asset.size)
        }
        for item in plan.works where item.action.carves {
            add(item.key, did: item.local.did, root: item.repo.root, bytes: item.local.size)
        }
        return out
    }

    /// - Parameter selected: plan item keys (choice keys) to carve.
    public func run(_ plan: ReleasePlan, selected: Set<String>,
                    events: @Sendable (ReleaseRunEvent) -> Void) async throws {
        var log = ReleaseRunLog.load(logURL)
        var ids: [IdRef: String] = [:]
        var pending: [Pending] = []

        func record(_ key: String, _ kind: ReleaseEntityKind, id: String, txid: String, did: String) throws {
            log.entries[key] = .init(kind: kind, id: id, txid: txid, did: did, at: Date())
            try log.save(logURL)
            pending.append(Pending(kind: kind, id: id, txid: txid))
            events(.carved(key: key, txid: txid))
        }

        func waitForRoom() async throws {
            while pending.count >= maxUnconfirmed {
                events(.waiting(unconfirmed: pending.count))
                try await Task.sleep(for: pollInterval)
                var still: [Pending] = []
                var failures: [String] = []
                for p in pending {
                    do {
                        if try await !backend.isConfirmed(kind: p.kind, id: p.id, txid: p.txid) { still.append(p) }
                    } catch {
                        still.append(p)
                        failures.append("\(p.kind.rawValue): \(error)")
                    }
                }
                if let first = failures.first {
                    events(.confirmCheckFailed(String(localized: "\(String(failures.count)) of \(String(pending.count)) lookups failed, e.g. \(first)")))
                }
                pending = still
            }
        }

        /// A carve already in the log for the same DID is not repeated.
        func alreadyCarved(_ key: String, did: String) -> ReleaseRunLog.Entry? {
            guard let entry = log.entries[key], entry.did == did else { return nil }
            return entry
        }

        // Ids carved by an earlier run, whether or not their items are
        // selected now: a code published last run and not parsed yet is
        // still `publish` in the plan, and an app picked alone this run
        // must reference it.
        var sent: [ProtocolRef: FamilyRow] = [:]
        for item in plan.protocols where item.action.carves {
            let key = ReleasePlanner.choiceKey(protocol: item.doc.ref)
            if let entry = alreadyCarved(key, did: item.carveDid) {
                ids[.protocolInRun(item.doc.ref)] = entry.id
                sent[item.doc.ref] = FamilyRow(ver: item.doc.ver, pid: entry.id, did: entry.did)
            } else if item.members != nil, item.action == .publish, let entry = log.entries[key] {
                // A root's DID is settled in the run, so the plan's may differ.
                ids[.protocolInRun(item.doc.ref)] = entry.id
            }
        }
        for item in plan.codes where item.action.carves {
            if let entry = alreadyCarved(ReleasePlanner.choiceKey(code: item.local.entry.name), did: item.local.did) {
                ids[.codeInRun(item.local.entry.name)] = entry.id
            }
        }

        // MARK: protocols
        var carvedNow = Set<ProtocolRef>()
        for planned in plan.protocols.filter({ $0.members == nil }) + plan.protocols.filter({ $0.members != nil })
        where planned.action.carves {
            var item = planned
            let key = ReleasePlanner.choiceKey(protocol: item.doc.ref)
            let ref = IdRef.protocolInRun(item.doc.ref)
            guard selected.contains(key) else { continue }
            var rootData: Data?
            if let members = item.members {
                do {
                    // The scan's document, edited since, is not what was planned.
                    guard ReleaseSyncFiles.did(try item.plannedRootData(members)) == item.carveDid else {
                        throw RunFailure.didChanged(item.doc.relativePath)
                    }
                    // Each member as its record stands now: carved in this
                    // run, or as it was if its carve did not go out.
                    var rows: [String: FamilyRow] = [:]
                    for member in members {
                        guard let row = sent[member.ref] ?? member.current else {
                            throw FamilyFailure.notCarved(member.ref.description)
                        }
                        rows[member.ref.sn] = row
                    }
                    let data = try ReleaseSyncFiles.rootData(item.doc, rows: rows, pid: item.action.targetId)
                    item.carveDid = ReleaseSyncFiles.did(data)
                    let asPublished = ReleaseSyncFiles.did(try ReleaseSyncFiles.rootData(item.doc, rows: rows, pid: nil))
                    if let onChain = item.record?.did, onChain == item.carveDid || onChain == asPublished {
                        events(.skipped(key: key, String(localized: "its member list did not change")))
                        continue
                    }
                    rootData = data
                } catch {
                    events(.failed(key: key, String(describing: error)))
                    continue
                }
                if item.action == .publish, let entry = log.entries[key] {
                    ids[ref] = entry.id
                    events(.skipped(key: key, "already carved in \(entry.txid.prefix(12))…"))
                    continue
                }
            }
            if let entry = alreadyCarved(key, did: item.carveDid) {
                ids[ref] = entry.id
                events(.skipped(key: key, "already carved in \(entry.txid.prefix(12))…"))
                continue
            }
            do {
                try Task.checkCancellation()
                var carve = try ReleaseCarves.protocolCarve(item)
                if let reviewer {
                    guard case .protocol(let reviewed)? = try await reviewer.review(.protocol(carve)) else {
                        throw ReviewSkipped()
                    }
                    carve = reviewed
                }
                if let rootData {
                    if try Data(contentsOf: item.doc.url) != rootData {
                        try rootData.write(to: item.doc.url, options: .atomic)
                        events(.membersWritten(file: item.doc.relativePath))
                    }
                } else if case .update(let pid) = item.action, item.doc.pid != pid {
                    let did = try ReleaseSyncFiles.writePid(pid, doc: item.doc)
                    guard did == item.carveDid else { throw RunFailure.didChanged(item.doc.relativePath) }
                    events(.pidWritten(file: item.doc.relativePath))
                } else {
                    let did = Hex.encode(Hash.doubleSha256(try Data(contentsOf: item.doc.url))).lowercased()
                    guard did == item.carveDid else { throw RunFailure.didChanged(item.doc.relativePath) }
                }
                if let why = offDisk(item.repo) {
                    events(.offDisk(key: key, file: item.doc.url.lastPathComponent, why))
                } else {
                    events(.step(key: key, String(localized: "storing \(item.doc.url.lastPathComponent) on DISK")))
                    try await storeOnDisk(item.doc.url, name: item.doc.url.lastPathComponent, key: key)
                }
                try await waitForRoom()
                events(.step(key: key, "carving"))
                let txid = try await backend.carveProtocol(carve)
                let id = item.action.targetId ?? txid
                ids[ref] = id
                sent[item.doc.ref] = FamilyRow(ver: item.doc.ver, pid: id, did: item.carveDid)
                carvedNow.insert(item.doc.ref)
                try record(key, .protocol, id: id, txid: txid, did: item.carveDid)
            } catch is CancellationError {
                throw CancellationError()
            } catch let changed as ReleaseSignerChanged {
                throw changed
            } catch is ReviewSkipped {
                events(.skipped(key: key, "skipped in review"))
            } catch {
                events(.failed(key: key, String(describing: error)))
            }
        }

        for root in plan.protocols where root.doc.pinsFamily && !carvedNow.contains(root.doc.ref) {
            if carvedNow.contains(where: { $0.type == root.doc.type }) {
                events(.rootOutdated(root: root.doc.ref.description))
            }
        }

        // MARK: codes
        for item in plan.codes where item.action.carves {
            let key = ReleasePlanner.choiceKey(code: item.local.entry.name)
            let ref = IdRef.codeInRun(item.local.entry.name)
            guard selected.contains(key) else { continue }
            if let entry = alreadyCarved(key, did: item.local.did) {
                ids[ref] = entry.id
                events(.skipped(key: key, "already carved in \(entry.txid.prefix(12))…"))
                continue
            }
            do {
                try Task.checkCancellation()
                var carve = try ReleaseCarves.codeCarve(item, ids: ids)
                let original = carve
                if let reviewer {
                    guard case .code(let reviewed)? = try await reviewer.review(.code(carve)) else {
                        throw ReviewSkipped()
                    }
                    carve = reviewed
                }
                if let why = offDisk(item.repo.root) {
                    events(.offDisk(key: key, file: item.local.assetName, why))
                } else {
                    events(.step(key: key, String(localized: "storing \(item.local.assetName) on DISK")))
                    try await storeOnDisk(item.local.zipURL, name: item.local.assetName, key: key)
                }
                // A zip already on the release may be in its signed DID list:
                // replacing it, even with the same files, changes its DID.
                // One not there yet must go up, DISK or not: the release is
                // where the carve's DID can be fetched from.
                if !item.local.onRelease {
                    events(.step(key: key, String(localized: "uploading \(item.local.assetName) to GitHub")))
                    transfer(.githubStarted(key: key, name: item.local.assetName))
                    defer { transfer(.githubFinished(key: key)) }
                    try await backend.uploadAsset(item.local.zipURL, repo: item.repo.manifest.github, tag: item.local.tag)
                }
                try await waitForRoom()
                events(.step(key: key, "carving"))
                let txid = try await backend.carveCode(carve)
                let id = item.action.targetId ?? txid
                ids[ref] = id
                try record(key, .code, id: id, txid: txid, did: item.local.did)
                if try ReleaseManifestEditor.writeBack(original: original, reviewed: carve, item: item) {
                    events(.manifestUpdated(file: item.repo.root.appendingPathComponent(ReleaseManifest.fileName).path))
                }
            } catch is CancellationError {
                throw CancellationError()
            } catch let changed as ReleaseSignerChanged {
                throw changed
            } catch is ReviewSkipped {
                events(.skipped(key: key, "skipped in review"))
            } catch {
                events(.failed(key: key, String(describing: error)))
            }
        }

        // MARK: apps
        for item in plan.apps where item.action.carves {
            let key = ReleasePlanner.choiceKey(app: item.local.entry.stdName)
            guard selected.contains(key) else { continue }
            if let entry = alreadyCarved(key, did: item.local.did) {
                events(.skipped(key: key, "already carved in \(entry.txid.prefix(12))…"))
                continue
            }
            do {
                try Task.checkCancellation()
                var carve = try ReleaseCarves.appCarve(item, ids: ids)
                let original = carve
                if let reviewer {
                    guard case .app(let reviewed)? = try await reviewer.review(.app(carve)) else {
                        throw ReviewSkipped()
                    }
                    carve = reviewed
                }
                if let why = offDisk(item.repo.root) {
                    events(.offDisk(key: key, file: item.local.asset.name, why))
                } else {
                    events(.step(key: key, String(localized: "storing \(item.local.asset.name) on DISK")))
                    let appCopies = item.local.entry.local.map {
                        ReleaseManifest.localFiles(root: item.repo.root, pattern: $0, name: item.local.asset.name)
                    } ?? []
                    try await storeReleasedFile(key: key, local: nil, candidates: appCopies, link: item.local.asset.url,
                                                name: item.local.asset.name, did: item.local.did) {
                        events(.step(key: key, $0))
                    }
                }
                try await waitForRoom()
                events(.step(key: key, "carving"))
                let txid = try await backend.carveApp(carve)
                try record(key, .app, id: item.action.targetId ?? txid, txid: txid, did: item.local.did)
                if try ReleaseManifestEditor.writeBack(original: original, reviewed: carve, item: item) {
                    events(.manifestUpdated(file: item.repo.root.appendingPathComponent(ReleaseManifest.fileName).path))
                }
            } catch is CancellationError {
                throw CancellationError()
            } catch let changed as ReleaseSignerChanged {
                throw changed
            } catch is ReviewSkipped {
                events(.skipped(key: key, "skipped in review"))
            } catch {
                events(.failed(key: key, String(describing: error)))
            }
        }

        // MARK: works
        for item in plan.works where item.action.carves {
            if let entry = alreadyCarved(item.key, did: item.local.did) { ids[.workInRun(item.key)] = entry.id }
        }
        for kind in WorkKind.carveOrder {
            for item in plan.works where item.local.entry.kind == kind && item.action.carves {
                let key = item.key
                guard selected.contains(key) else { continue }
                if let entry = alreadyCarved(key, did: item.local.did) {
                    events(.skipped(key: key, "already carved in \(entry.txid.prefix(12))…"))
                    continue
                }
                do {
                    try Task.checkCancellation()
                    var reviewed = try ReleaseCarves.workCarve(item, ids: ids)
                    let original = reviewed
                    if let reviewer {
                        guard case .work(let edited)? = try await reviewer.review(.work(reviewed)) else {
                            throw ReviewSkipped()
                        }
                        reviewed = edited
                    }
                    var carve = reviewed
                    // Every work's file goes onto DISK, unless its repo is
                    // kept off it; its DISK location is written into the
                    // record only when the manifest asks.
                    if let why = offDisk(item.repo.root) {
                        events(.offDisk(key: key, file: item.local.fileName, why))
                    } else {
                        events(.step(key: key, String(localized: "storing \(item.local.fileName) on DISK")))
                        let workCopies = item.local.entry.local.map {
                            ReleaseManifest.localFiles(root: item.repo.root, pattern: $0, name: item.local.fileName)
                        } ?? []
                        try await storeReleasedFile(key: key, local: item.local.fileURL, candidates: workCopies,
                                                    link: item.local.locas.first,
                                                    name: item.local.fileName, did: item.local.did) {
                            events(.step(key: key, $0))
                        }
                    }
                    if carve.disk {
                        // Off DISK this time, the file may still be there
                        // from an earlier run; if not, the record names no
                        // DISK rather than one that does not hold it.
                        let disk = await backend.diskLocas(did: carve.did)
                        if disk.isEmpty {
                            events(.offDisk(key: key, file: item.local.fileName,
                                            String(localized: "it is not on DISK, so the record names no DISK location")))
                        }
                        carve = carve.withDisk(disk)
                    }
                    try await waitForRoom()
                    events(.step(key: key, "carving"))
                    let txid = try await backend.carveWork(carve)
                    ids[.workInRun(key)] = item.action.targetId ?? txid
                    try record(key, kind.entityKind, id: item.action.targetId ?? txid, txid: txid, did: item.local.did)
                    if try ReleaseManifestEditor.writeBack(original: original, reviewed: reviewed, item: item,
                                                           publishedId: item.action.targetId == nil ? txid : nil) {
                        events(.manifestUpdated(file: item.repo.root.appendingPathComponent(ReleaseManifest.fileName).path))
                    }
                } catch is CancellationError {
                    throw CancellationError()
                } catch let changed as ReleaseSignerChanged {
                    throw changed
                } catch is ReviewSkipped {
                    events(.skipped(key: key, "skipped in review"))
                } catch {
                    events(.failed(key: key, String(describing: error)))
                }
            }
        }
    }
}
