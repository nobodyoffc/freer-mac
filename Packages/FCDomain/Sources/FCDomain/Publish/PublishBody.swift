import Foundation
import FCCore

/// The bytes behind ``TextRecord/did`` — putting a body where the
/// carve can point at it, and getting one back.
///
/// **Why the body is not on the chain.** FEIP21 has no content field.
/// A published work is catalogued on chain and stored off it, and the
/// only thing tying the two together is `did`. That field is opaque to
/// the indexer, so the convention is this app's to choose, and the
/// choice is the one the rest of the app already runs on: **`did` is
/// the raw DID — hex `sha256x2` of the body — and the bytes go to DISK
/// through the Phase 8.4 stack.**
///
/// The point of hashing rather than naming is that the pointer becomes
/// self-verifying. A location can lie; a hash cannot. Every read below
/// hashes what arrived and refuses it unless it matches the `did` the
/// carve committed to, so a DISK that serves the wrong bytes — or the
/// right bytes for a different work — is caught rather than believed.
///
/// **Public, unencrypted, permanent.** This is ``HatSyncService/uploadRaw(hatId:permanent:dataLifeDays:progress:)``,
/// not the two-HAT cipher flow a shared file uses: a published work is
/// meant to be readable by strangers who hold no key of ours, and it is
/// carved (`disk.carve`) rather than `put`, because a catalogue entry
/// that outlives its body is a dead link with a permanent record.
public struct PublishBody {

    /// A DISK client for somebody else's server. Supplied by the app
    /// shell, which is the only layer that can open connections; nil in
    /// tests and headless callers, where the third read attempt below
    /// simply does not happen.
    public typealias DiskResolver = @Sendable (_ publisherFid: String) async -> DiskService?

    /// A DISK client for one entry of a record's ``TextRecord/locas`` —
    /// a `(sid)<SID>` or a `fudp://host:port`. Nil when the entry
    /// cannot be resolved or connected to.
    public typealias LocaResolver = @Sendable (_ loca: String) async -> DiskService?

    /// The most locations a carve lists. FEIP21–25 ask for no more than
    /// three: each `(sid)` entry is about 72 bytes of an OP_RETURN that
    /// the title and summary also have to fit in.
    public static let maxCarvedLocas = 3

    public enum Failure: Error, CustomStringConvertible {
        case emptyBody
        case notUtf8(did: String)
        case unreachable(did: String, diagnostics: String)
        case fileChanged(did: String, url: URL)
        case fileGone(did: String, name: String?)
        case underlying(Error)

        public var description: String {
            switch self {
            case .emptyBody:
                return "PublishBody: nothing to publish — the body is empty"
            case .notUtf8(let did):
                return "PublishBody: the bytes at \(did) are not UTF-8 text. They hash correctly, so this is the right file for the wrong kind of record."
            case let .unreachable(did, diagnostics):
                return "PublishBody: could not fetch the body at \(did) — \(diagnostics). The record is on chain; its bytes are not on any DISK this identity can reach."
            case let .fileChanged(did, url):
                return "PublishBody: \(url.lastPathComponent) changed after it was hashed, so it no longer matches \(did). Choose or drop the file again to take its new digest."
            case let .fileGone(did, name):
                return "PublishBody: \(name ?? "the file") behind \(did) is no longer on this Mac as it was hashed — moved, deleted or edited — and no DISK holds it. Choose or drop the file again."
            case .underlying(let e):
                return "PublishBody: \(e)"
            }
        }
    }

    public let files: FileVault
    public let hats: HatsStore
    public let sync: HatSyncService
    public let disk: DiskService
    public let foreignDisk: DiskResolver?
    public let locaDisk: LocaResolver?

    public init(
        files: FileVault,
        hats: HatsStore,
        sync: HatSyncService,
        disk: DiskService,
        foreignDisk: DiskResolver? = nil,
        locaDisk: LocaResolver? = nil
    ) {
        self.files = files
        self.hats = hats
        self.sync = sync
        self.disk = disk
        self.foreignDisk = foreignDisk
        self.locaDisk = locaDisk
    }

    // MARK: - locations to carve

    /// The `locas` a publish or update of `did` should carry: the DISK
    /// locations its HAT records, in the order they were added.
    ///
    /// **An update resends the list, it does not append to it.** The
    /// parser replaces the entity's `locas` with whatever the op carries,
    /// so `keeping` — the record's current list — is merged in front
    /// when the body is unchanged; otherwise an edit to the title would
    /// silently drop a mirror somebody else had added. When the body
    /// changed, the old list described the old bytes and is not kept.
    ///
    /// Nil rather than `[]` when there is nothing to say, so the carve
    /// omits the key and spends no bytes on it.
    public func carvedLocas(did: String?, keeping: [String]? = nil, previousDid: String? = nil) -> [String]? {
        guard let did, !did.isEmpty else { return nil }
        var list: [String] = []
        if previousDid == did { list.append(contentsOf: keeping ?? []) }
        let hat = (try? hats.hat(id: did)) ?? nil
        var hatLocas = hat?.remoteLocas ?? []
        // A HAT carrying a plaintext key came over IM: its DISK entries
        // are where the *encrypted* copy lives. Only our own DISK, which
        // a publish has just given the plaintext, is safe to name.
        if hat?.key != nil { hatLocas = hatLocas.filter { $0 == sync.currentLocation } }
        for loca in hatLocas where !Self.isPlaceholder(loca) && !list.contains(loca) {
            list.append(loca)
        }
        let capped = Array(list.prefix(Self.maxCarvedLocas))
        return capped.isEmpty ? nil : capped
    }

    /// ``HatSyncService/currentLocation`` falls back to `fudp://unknown`
    /// when no DISK is configured; that is a placeholder for the local
    /// HAT store, not an address anyone else can use.
    private static func isPlaceholder(_ loca: String) -> Bool {
        loca == Hat.fudpLocationPrefix + "unknown"
    }

    /// The entries of a record's `locas` this app can fetch from by
    /// itself: DISK services, by SID or by FUDP address. `https://`
    /// entries are left to the user — see ``webLocas(_:)``.
    public static func diskLocas(_ locas: [String]?) -> [String] {
        (locas ?? []).filter {
            $0.hasPrefix(Hat.sidLocationPrefix) || $0.hasPrefix(Hat.fudpLocationPrefix)
        }
    }

    /// The `http(s)://` entries of a record's `locas`. Shown as links,
    /// never fetched unasked (FEIP21 Locations, rule 4): a request to a
    /// URL goes to a server nobody vouched for, and tells it who asked.
    public static func webLocas(_ locas: [String]?) -> [URL] {
        (locas ?? []).compactMap { loca in
            let lower = loca.lowercased()
            guard lower.hasPrefix("https://") || lower.hasPrefix("http://") else { return nil }
            return URL(string: loca)
        }
    }

    // MARK: - writing

    /// The DID a body *will* have, without storing anything.
    ///
    /// Lets a compose form show the pointer it is about to carve, and
    /// lets a caller notice that a re-publish of unchanged text needs
    /// no upload at all: identical bytes are identical content, and
    /// content-addressing means the second copy is the first one.
    public static func did(for body: String) -> String {
        Hex.encode(Hash.doubleSha256(Data(body.utf8)))
    }

    /// Store `body` and return its DID — what goes in the carve.
    ///
    /// Writes an app-managed copy under the vault's data directory,
    /// registers it as a HAT, and uploads it. Re-storing the same text
    /// is idempotent: the DID is the same, the local copy is already
    /// there, and the upload adds a location to a HAT that already
    /// exists rather than making a second one.
    ///
    /// **The upload is the slow part and the one that can fail.** It is
    /// deliberately done *before* the carve is built, so a publish that
    /// cannot reach a DISK fails while it is still free — carving a
    /// pointer to bytes nobody can fetch costs a fee and produces a
    /// permanent dead link.
    @discardableResult
    public func store(
        _ body: String,
        name: String? = nil,
        progress: (@Sendable (Int64, Int64) -> Void)? = nil
    ) async throws -> String {
        let did = try storeLocally(body, name: name)
        do {
            try await sync.uploadRaw(hatId: did, permanent: true, progress: progress)
        } catch {
            throw Failure.underlying(error)
        }
        return did
    }

    /// Write the body and register it, without uploading — what a
    /// **draft** needs.
    ///
    /// A draft has to remember its text somewhere, and the record has
    /// nowhere to put it: FEIP21 has no content field, so ``TextRecord``
    /// has none either. Keeping the draft's body in the HAT store under
    /// the DID it will eventually be published as means a draft and its
    /// published form are the same bytes in the same place — saving,
    /// reopening and finally publishing never re-derive it — and it
    /// costs nothing until somebody chooses to pay.
    @discardableResult
    public func storeLocally(_ body: String, name: String? = nil) throws -> String {
        guard !body.isEmpty else { throw Failure.emptyBody }
        let data = Data(body.utf8)
        let did = Hex.encode(Hash.doubleSha256(data))
        let url = files.defaultLocalURL(did: did)
        do {
            try FileManager.default.createDirectory(
                at: files.dataDirectory, withIntermediateDirectories: true
            )
            if !FileManager.default.fileExists(atPath: url.path) {
                try data.write(to: url, options: .atomic)
            }
            _ = try files.registerFile(
                at: url,
                name: name ?? "\(String(did.prefix(8))).txt",
                types: ["text/plain"]
            )
        } catch {
            throw Failure.underlying(error)
        }
        return did
    }

    /// Store a **file** as a work's body and return its DID — the
    /// image, sound or video case, where the body is bytes the user
    /// picked rather than text they typed.
    ///
    /// **The original is referenced, not copied.** ``FileVault`` hashes
    /// the file where it lies and registers that path as the HAT's
    /// location, which is the Phase 8.4 decision: importing a 40 MB
    /// photograph costs one hash pass, not a duplicate on disk. The
    /// upload then streams from the user's own file.
    @discardableResult
    public func storeFile(
        at url: URL,
        name: String? = nil,
        types: [String]? = nil,
        progress: (@Sendable (Int64, Int64) -> Void)? = nil
    ) async throws -> String {
        let did = try storeFileLocally(at: url, name: name, types: types)
        do {
            try await sync.uploadRaw(hatId: did, permanent: true, progress: progress)
        } catch {
            throw Failure.underlying(error)
        }
        return did
    }

    /// Register a file without uploading it — the draft case, matching
    /// ``storeLocally(_:name:)`` for text.
    @discardableResult
    public func storeFileLocally(
        at url: URL, name: String? = nil, types: [String]? = nil
    ) throws -> String {
        let hat: Hat
        do {
            hat = try files.registerFile(at: url, name: name, types: types)
        } catch {
            throw Failure.underlying(error)
        }
        guard let did = hat.id, !did.isEmpty else {
            throw Failure.underlying(Failure.emptyBody)
        }
        return did
    }

    // MARK: - reading

    /// Fetch the body a `did` points at and hand back the file holding
    /// it. The generic read — text, image, sound and video all want
    /// bytes on disk, and only the caller knows what they mean.
    ///
    /// Three attempts, in order, and the order is the point:
    ///
    /// 1. **Local.** We published it, or read it once already. Costs a
    ///    `stat` — ``FileVault/resolve(hatId:)`` re-hashes only when
    ///    the file has actually changed underneath us.
    /// 2. **Our own DISK.** The common case for a work published on the
    ///    same server we use, which on a network with few DISKs is most
    ///    of them.
    /// 3. **The record's own `locas`** — the DISK services the
    ///    publisher said hold the body. `https://` entries are skipped
    ///    here; the pane offers them as links.
    /// 4. **The publisher's DISK**, if `publisher` is known and the app
    ///    shell supplied a ``DiskResolver``. Their home map is where
    ///    their bytes are; ours has no reason to hold them. Still asked
    ///    after `locas`, because records carved before `locas` existed
    ///    have none.
    ///
    /// Every attempt verifies the hash. A failure carries what each
    /// attempt said, because a fetch that quietly finds nothing is
    /// otherwise impossible to diagnose — the same reason
    /// ``HatSyncService/download(hatId:privkey:progress:)`` accumulates
    /// its `diag` string.
    public func fetchURL(
        did: String,
        publisher: String? = nil,
        locas: [String]? = nil,
        work: Hat? = nil,
        progress: (@Sendable (Int64) -> Void)? = nil
    ) async throws -> URL {
        var diagnostics: [String] = []

        // A HAT already held for this DID still learns the work's
        // name, type and locations — a copy fetched before this existed
        // carries only the did-prefix placeholder.
        if let work, let existing = try hats.hat(id: did) {
            let merged = try Hat.mergeWork(existing, work)
            if merged != existing { _ = try hats.upsert(merged) }
        }

        // 1. Local.
        if (try? hats.exists(id: did)) == true {
            if case .available(let url) = try files.resolve(hatId: did) {
                return url
            }
            diagnostics.append("local=none")
        } else {
            diagnostics.append("local=noHat")
        }

        // 2. Our own DISK. `download` fetches through the session's own
        //    client whatever the locations say, so the HAT needs a
        //    remote location for the direct path to be attempted at all.
        do {
            try ensureRemoteHat(did: did, work: work)
            return try await sync.download(hatId: did, progress: progress)
        } catch {
            diagnostics.append("ownDisk=\(Self.short(error))")
        }

        // 3. The record's listed locations. Our own DISK was asked
        //    above, so its entry is not asked again.
        if let locaDisk {
            for loca in Self.diskLocas(locas) where loca != sync.currentLocation {
                guard let remote = await locaDisk(loca) else {
                    diagnostics.append("\(loca.middleElided())=unresolved")
                    continue
                }
                do {
                    return try await fetch(did: did, from: remote, work: work, progress: progress)
                } catch {
                    diagnostics.append("\(loca.middleElided())=\(Self.short(error))")
                }
            }
        }

        // 4. The publisher's DISK.
        if let publisher, !publisher.isEmpty, let foreignDisk {
            if let remote = await foreignDisk(publisher) {
                do {
                    return try await fetch(did: did, from: remote, work: work, progress: progress)
                } catch {
                    diagnostics.append("publisherDisk=\(Self.short(error))")
                }
            } else {
                diagnostics.append("publisherDisk=unresolved")
            }
        }

        throw Failure.unreachable(did: did, diagnostics: diagnostics.joined(separator: "; "))
    }

    /// The body as text — ``fetchURL(did:publisher:locas:progress:)`` plus a
    /// UTF-8 decode.
    ///
    /// **The decode is deliberately not part of the retry.** Bytes that
    /// arrive, hash correctly and turn out not to be text are a final
    /// answer, not a failed attempt: asking a second server for the
    /// same DID can only return the same bytes. Folding that into the
    /// fetch loop reported a successfully fetched file as unreachable.
    public func read(
        did: String,
        publisher: String? = nil,
        locas: [String]? = nil,
        work: Hat? = nil,
        progress: (@Sendable (Int64) -> Void)? = nil
    ) async throws -> String {
        let url = try await fetchURL(did: did, publisher: publisher, locas: locas, work: work, progress: progress)
        return try Self.text(at: url, did: did)
    }

    /// Keep bytes that arrived by some other road — a website the reader
    /// chose to load — as an app-managed copy, so the next read, and a
    /// list's thumbnail, find them here. Refused unless they hash to
    /// `did`. The HAT is `work` (merged into one already held), or a
    /// did-prefix placeholder; no DISK location is claimed for it.
    @discardableResult
    public func keepVerified(_ data: Data, did: String, work: Hat? = nil) throws -> URL {
        let did = did.lowercased()
        let got = Hex.encode(Hash.doubleSha256(data)).lowercased()
        guard got == did else {
            throw Failure.unreachable(did: did, diagnostics: "bytes hash to \(String(got.prefix(12)))…")
        }
        let destination = files.defaultLocalURL(did: did)
        do {
            try FileManager.default.createDirectory(at: files.dataDirectory, withIntermediateDirectories: true)
            try data.write(to: destination, options: .atomic)
            if let existing = try hats.hat(id: did) {
                if let work {
                    let merged = try Hat.mergeWork(existing, work)
                    if merged != existing { _ = try hats.upsert(merged) }
                }
            } else {
                let now = Hat.currentTimeMillis()
                _ = try hats.upsert(work ?? Hat(
                    born: now, last: now, name: String(did.prefix(8)),
                    types: ["application/octet-stream"], state: .active, id: did
                ))
            }
            _ = try files.adoptAppCopy(hatId: did, at: destination)
        } catch {
            throw Failure.underlying(error)
        }
        return destination
    }

    /// Whether a body is already on this machine — what a list uses to
    /// decide between showing the text and offering to fetch it.
    public func isLocal(did: String) -> Bool {
        guard (try? hats.exists(id: did)) == true else { return false }
        guard let resolution = try? files.resolve(hatId: did) else { return false }
        if case .available = resolution { return true }
        return false
    }

    // MARK: - internals

    /// Make sure a HAT exists for `did` carrying at least one remote
    /// location, so the direct-fetch path is tried.
    ///
    /// A record we are reading for the first time has no HAT at all;
    /// one we published has a local location and possibly no remote.
    /// Given the work (``Hat/fromWork(kind:did:title:format:summary:locas:nowMs:)``),
    /// a new HAT describes it; without one, a did-prefix placeholder.
    private func ensureRemoteHat(did: String, work: Hat? = nil) throws {
        let now = Hat.currentTimeMillis()
        if let existing = try hats.hat(id: did) {
            if existing.remoteLocas.isEmpty {
                _ = try hats.addLoca(sync.currentLocation, toId: did)
            }
            return
        }
        if var work {
            if work.remoteLocas.isEmpty { work.addLoca(sync.currentLocation, nowMs: now) }
            _ = try hats.upsert(work)
            return
        }
        _ = try hats.upsert(Hat(
            born: now,
            last: now,
            name: String(did.prefix(8)),
            types: ["text/plain"],
            state: .active,
            locas: [sync.currentLocation],
            id: did
        ))
    }

    /// Pull `did` from a foreign DISK, verify it against the DID, and
    /// adopt it as an app-managed copy so the next read is local.
    private func fetch(
        did: String,
        from remote: DiskService,
        work: Hat? = nil,
        progress: (@Sendable (Int64) -> Void)?
    ) async throws -> URL {
        let destination = files.defaultLocalURL(did: did)
        try FileManager.default.createDirectory(
            at: files.dataDirectory, withIntermediateDirectories: true
        )
        try await remote.get(did: did, to: destination, progress: progress)
        let got = try Hex.encode(Hash.doubleSha256(fileAt: destination))
        guard got == did else {
            try? FileManager.default.removeItem(at: destination)
            throw Failure.unreachable(
                did: did, diagnostics: "publisher's DISK served \(String(got.prefix(12)))…"
            )
        }
        try ensureRemoteHat(did: did, work: work)
        _ = try files.adoptAppCopy(hatId: did, at: destination)
        return destination
    }

    private static func text(at url: URL, did: String) throws -> String {
        let data: Data
        do {
            data = try Data(contentsOf: url)
        } catch {
            throw Failure.underlying(error)
        }
        guard let string = String(data: data, encoding: .utf8) else {
            throw Failure.notUtf8(did: did)
        }
        return string
    }

    private static func short(_ error: Error) -> String {
        let text = "\(error)"
        return text.count > 120 ? String(text.prefix(120)) + "…" : text
    }
}

// MARK: - a listed file: DISK first, then its link

extension PublishBody {

    /// The size of `did` on our own DISK, for a progress bar's total.
    /// Nil when it is not there, the DISK does not say, or it cannot
    /// be asked.
    public func diskSize(did: String) async -> Int64? {
        guard let item = try? await disk.check(did: did.lowercased()),
              let size = item.size, size > 0
        else { return nil }
        return size
    }

    /// A file a record lists by digest and link — an App's build: this
    /// Mac, then our own DISK by `did`, then `link`. What comes from the
    /// link is kept only when it hashes to `did`, because the link is
    /// the record's word and a server can serve anything.
    ///
    /// `onTotal` hears the size before the bytes arrive when a source
    /// says it (our DISK, or the link's `Content-Length`); `progress`
    /// hears the bytes received so far, starting again for each source.
    public func fetchListed(
        did: String,
        link: URL?,
        work: Hat? = nil,
        onTotal: (@Sendable (Int64) -> Void)? = nil,
        progress: (@Sendable (Int64) -> Void)? = nil
    ) async throws -> URL {
        let did = did.lowercased()
        if !isLocal(did: did), let size = await diskSize(did: did) { onTotal?(size) }
        let diskError: Error
        do {
            return try await fetchURL(did: did, work: work, progress: progress)
        } catch {
            diskError = error
        }
        guard let link, let scheme = link.scheme?.lowercased(), scheme == "https" || scheme == "http" else {
            throw diskError
        }
        do {
            return try await fetchFromWeb(did: did, link: link, work: work, onTotal: onTotal, progress: progress)
        } catch {
            throw Failure.unreachable(
                did: did, diagnostics: "\(Self.short(diskError)); link=\(Self.short(error))"
            )
        }
    }

    /// Download `link` to a temporary file, verify it against `did`, and
    /// adopt it as the app-managed copy.
    private func fetchFromWeb(
        did: String,
        link: URL,
        work: Hat?,
        onTotal: (@Sendable (Int64) -> Void)?,
        progress: (@Sendable (Int64) -> Void)?
    ) async throws -> URL {
        let (bytes, response) = try await URLSession.shared.bytes(from: link)
        if let http = response as? HTTPURLResponse, http.statusCode != 200 {
            throw Failure.unreachable(did: did, diagnostics: "HTTP \(http.statusCode)")
        }
        if response.expectedContentLength > 0 { onTotal?(response.expectedContentLength) }

        try FileManager.default.createDirectory(at: files.dataDirectory, withIntermediateDirectories: true)
        let part = files.dataDirectory.appendingPathComponent(did + ".part")
        try? FileManager.default.removeItem(at: part)
        FileManager.default.createFile(atPath: part.path, contents: nil)
        defer { try? FileManager.default.removeItem(at: part) }
        let handle = try FileHandle(forWritingTo: part)
        var buffer = Data()
        buffer.reserveCapacity(1 << 16)
        var received: Int64 = 0
        do {
            for try await byte in bytes {
                buffer.append(byte)
                if buffer.count >= 1 << 16 {
                    try handle.write(contentsOf: buffer)
                    received += Int64(buffer.count)
                    buffer.removeAll(keepingCapacity: true)
                    progress?(received)
                }
            }
            if !buffer.isEmpty {
                try handle.write(contentsOf: buffer)
                received += Int64(buffer.count)
                progress?(received)
            }
            try handle.close()
        } catch {
            try? handle.close()
            throw error
        }

        let got = try Hex.encode(Hash.doubleSha256(fileAt: part)).lowercased()
        guard got == did else {
            throw Failure.unreachable(did: did, diagnostics: "the link served \(String(got.prefix(12)))…")
        }
        let destination = files.defaultLocalURL(did: did)
        try? FileManager.default.removeItem(at: destination)
        try FileManager.default.moveItem(at: part, to: destination)
        if let existing = try hats.hat(id: did) {
            if let work {
                let merged = try Hat.mergeWork(existing, work)
                if merged != existing { _ = try hats.upsert(merged) }
            }
        } else {
            let now = Hat.currentTimeMillis()
            _ = try hats.upsert(work ?? Hat(
                born: now, last: now, name: String(did.prefix(8)),
                types: ["application/octet-stream"], state: .active, id: did
            ))
        }
        _ = try files.adoptAppCopy(hatId: did, at: destination)
        return destination
    }
}

// MARK: - a file named by digest: put on DISK at publish

extension PublishBody {

    /// What this Mac holds for a digest a composer is about to carve.
    public enum LocalState: Equatable, Sendable {
        /// The bytes are here and still hash to the digest.
        case here(URL)
        /// The file the digest was taken from has been edited since.
        case changed(URL, newDid: String)
        /// No bytes for it on this Mac: a digest typed in, or of a file
        /// that has moved. The carve names it; nothing is uploaded.
        case absent
    }

    /// Whether a digest names bytes on this Mac. Costs a `stat` for a
    /// file that is unchanged, a hash pass for one that is not.
    public func localState(did: String) -> LocalState {
        let did = did.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard did.count == 64, (try? hats.exists(id: did)) == true,
              let resolution = try? files.inspect(hatId: did)
        else { return .absent }
        switch resolution {
        case .available(let url): return .here(url)
        case let .modified(url, newDid): return .changed(url, newDid: newDid)
        case .unavailable: return .absent
        }
    }

    public enum DiskOutcome: Equatable, Sendable {
        case uploaded
        case alreadyOnDisk
        /// Not on this Mac: the carve names a digest nothing here holds.
        case notHere
    }

    /// Put the bytes behind `did` on our DISK, permanently and in the
    /// clear, if this Mac holds them — what a code, protocol or app
    /// composer does just before the carve, for a file the user dropped
    /// or chose. Dropping only hashes and registers
    /// (``storeFileLocally(at:name:types:)``), so a draft puts nothing
    /// on DISK.
    ///
    /// A file edited since it was hashed is refused rather than
    /// uploaded: its bytes are no longer the ones the digest names, and
    /// a notarized or re-signed build changes exactly that way.
    @discardableResult
    public func ensureOnDisk(
        did: String,
        progress: (@Sendable (Int64, Int64) -> Void)? = nil
    ) async throws -> DiskOutcome {
        let did = did.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        switch localState(did: did) {
        case .absent:
            // A HAT that was only ever registered here — no DISK, no
            // other location — is a file somebody dropped or chose on
            // this Mac, now moved or edited out from under its digest
            // (something else may have resolved it and let it go). The
            // carve would name bytes nobody holds, so say so.
            if let hat = try? hats.hat(id: did), hat.remoteLocas.isEmpty,
               (try? await disk.check(did: did)) ?? nil == nil {
                throw Failure.fileGone(did: did, name: hat.name)
            }
            return .notHere
        case let .changed(url, _):
            throw Failure.fileChanged(did: did, url: url)
        case .here:
            // Already carved permanently: nothing to pay for twice.
            if let item = try? await disk.check(did: did), item.expire == nil {
                _ = try? hats.addLoca(sync.currentLocation, toId: did)
                return .alreadyOnDisk
            }
            do {
                try await sync.uploadRaw(hatId: did, permanent: true, progress: progress)
            } catch {
                throw Failure.underlying(error)
            }
            return .uploaded
        }
    }
}
