import Foundation
import FCCore
import FCTransport

/// Downloads a DISK file in pieces (ranged `disk.get`, FAPI12 §4.3),
/// appending each to a `.part` file, so a download that breaks off
/// resumes where it stopped instead of starting again from byte 0.
///
/// Port of `DiskRangeDownloader` in FC-AJDK / FC-JDK, with the same rules:
///
/// - A file's DID is the sha256x2 of its content, so pieces may come from
///   any server holding that DID, and the finished file is checked
///   against it before it is used: a mismatch discards the `.part`.
/// - A server that predates ranged `disk.get` ignores the range and sends
///   the whole file. Past byte 0 a correct piece is always smaller than
///   the file, so a reply exactly the file's size is the whole file. A
///   reply with no size is the whole file only if its length differs
///   from the piece asked for, or it hashes to the DID.
/// - A timed-out piece is retried quietly a few times; a refusal is not;
///   nor is a piece that could not be sent for lack of a network — the
///   request would only wait in the transport to be delivered later.
/// - A wrong-size piece is dropped alone: the bytes already held are
///   checked against the DID at the end anyway.
/// - Piece size adapts to the link: each piece is sized to take about
///   ``targetPieceMs`` at the speed of the one before, at most doubling per
///   piece, between ``pieceBytes`` and ``maxPieceBytes``, and back to the
///   smallest after a failed piece. Each piece costs a round trip of idle
///   time, which on a fast link was about half of every 1 MiB piece.
public final class DiskRangeDownloader: @unchecked Sendable {

    /// Bytes requested for the first piece, and the least ever per piece.
    public static let pieceBytes: Int64 = 1 << 20
    /// The most requested per piece.
    public static let maxPieceBytes: Int64 = 8 << 20
    /// How long a piece should take: the next is sized from the last one's speed.
    static let targetPieceMs: Int64 = 4_000
    /// Tries per piece for timeouts and transient server errors.
    public static let pieceAttempts = 3
    /// The piece could not be sent: this device has no usable network.
    public static let networkDown = 599
    static let retryable: Set<Int> = [408, 429, 500, 502, 503, 504]
    /// `.part` files untouched this long are deleted.
    public static let partMaxAgeMs: Int64 = 7 * 24 * 3600 * 1000

    /// The result of fetching one range.
    public struct Piece: Sendable {
        /// 0 = success; otherwise a FAPI/HTTP-like code.
        public var code: Int
        public var message: String?
        /// The server's metadata; its `size` is the whole file's.
        public var meta: DiskItem?
        /// The bytes received (the whole file, from an old server).
        public var data: URL?

        public init(code: Int, message: String? = nil, meta: DiskItem? = nil, data: URL? = nil) {
            self.code = code
            self.message = message
            self.meta = meta
            self.data = data
        }
    }

    public typealias PieceFetcher = @Sendable (
        _ offset: Int64, _ length: Int64, _ progress: (@Sendable (Int64) -> Void)?
    ) async throws -> Piece

    public enum Failure: Error, CustomStringConvertible {
        /// Stopped; the `.part` is kept and the next download resumes there.
        case stopped(String)
        /// The partial download was wrong and is gone; the next starts over.
        case discarded(String)

        public var description: String {
            switch self {
            case .stopped(let why): return "Download stopped: \(why)"
            case .discarded(let why): return "Download failed: \(why)"
            }
        }
    }

    private let pieceBytes: Int64
    private let maxPieceBytes: Int64
    private let retryDelayMs: UInt64
    private let nowMs: @Sendable () -> Int64

    private static let monotonicMs: @Sendable () -> Int64 = {
        Int64(DispatchTime.now().uptimeNanoseconds / 1_000_000)
    }

    public init() {
        self.pieceBytes = Self.pieceBytes
        self.maxPieceBytes = Self.maxPieceBytes
        self.retryDelayMs = 2_000
        self.nowMs = Self.monotonicMs
    }

    /// Fixed piece size (for tests).
    init(pieceBytes: Int64, retryDelayMs: UInt64) {
        self.pieceBytes = pieceBytes
        self.maxPieceBytes = pieceBytes
        self.retryDelayMs = retryDelayMs
        self.nowMs = Self.monotonicMs
    }

    init(pieceBytes: Int64, maxPieceBytes: Int64, retryDelayMs: UInt64,
         nowMs: @escaping @Sendable () -> Int64) {
        self.pieceBytes = pieceBytes
        self.maxPieceBytes = max(pieceBytes, maxPieceBytes)
        self.retryDelayMs = retryDelayMs
        self.nowMs = nowMs
    }

    /// The next piece's size: what the last piece's speed delivers in
    /// ``targetPieceMs``, at most twice the last request, within
    /// [`pieceBytes`, `maxPieceBytes`].
    func nextPieceBytes(requested: Int64, received: Int64, elapsedMs: Int64) -> Int64 {
        let target = elapsedMs <= 0 ? Int64.max : received * Self.targetPieceMs / elapsedMs
        let next = min(target, requested * 2)
        return max(pieceBytes, min(maxPieceBytes, next))
    }

    // MARK: - part files

    private static let sweepOnce = SweepOnce()

    /// Where the partial download of `did` lives, under Caches (it can be
    /// rebuilt, so the system may purge it). Parts older than
    /// ``partMaxAgeMs`` are swept once per process.
    public static func partURL(did: String) -> URL {
        let base = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        let dir = base.appendingPathComponent("disk-parts", isDirectory: true)
        sweepOnce.run { sweepParts(in: dir) }
        return dir.appendingPathComponent(did.lowercased() + ".part")
    }

    static func sweepParts(in dir: URL, nowMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000)) {
        let fm = FileManager.default
        guard let names = try? fm.contentsOfDirectory(atPath: dir.path) else { return }
        for name in names {
            let url = dir.appendingPathComponent(name)
            guard let modified = (try? fm.attributesOfItem(atPath: url.path))?[.modificationDate] as? Date
            else { continue }
            if nowMs - Int64(modified.timeIntervalSince1970 * 1000) > partMaxAgeMs {
                try? fm.removeItem(at: url)
            }
        }
    }

    // MARK: - download

    /// Download `did` into `outputURL`, resuming from `partURL`.
    ///
    /// - Parameter progress: the bytes held so far, including any resumed part.
    /// - Returns: the server's metadata.
    /// - Throws: ``Failure``, or `CancellationError` (the part is kept).
    @discardableResult
    public func download(
        did: String,
        to outputURL: URL,
        partURL: URL,
        progress: (@Sendable (Int64) -> Void)? = nil,
        fetch: PieceFetcher
    ) async throws -> DiskItem {
        let key = did.lowercased()
        await DidGate.shared.acquire(key)
        do {
            let item = try await downloadLocked(did: key, to: outputURL, partURL: partURL,
                                                progress: progress, fetch: fetch)
            await DidGate.shared.release(key)
            return item
        } catch {
            await DidGate.shared.release(key)
            throw error
        }
    }

    private func downloadLocked(
        did: String,
        to outputURL: URL,
        partURL: URL,
        progress: (@Sendable (Int64) -> Void)?,
        fetch: PieceFetcher
    ) async throws -> DiskItem {
        let fm = FileManager.default
        // Two requests for the same file (two taps, or a thumbnail and the
        // viewer) meet at the gate: the second waits, then finds the first
        // one's finished file. Only a file already here is hashed, so a
        // normal download costs nothing extra.
        let have = Self.length(of: outputURL)
        if have > 0 && Self.matches(outputURL, did: did) {
            log("\(did.prefix(12)): already downloaded (\(have) bytes), by a download that held the gate before this one")
            return DiskItem(id: did, size: have)
        }
        try fm.createDirectory(at: partURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        var meta: DiskItem?
        var total: Int64 = -1
        var failures = 0
        // This piece's size; adapts to the link once the file's size is known.
        var next = pieceBytes
        let resumedFrom = Self.length(of: partURL)
        if resumedFrom > 0 { log("\(did.prefix(12)): resuming at \(resumedFrom) bytes") }

        while true {
            try Task.checkCancellation()
            let offset = Self.length(of: partURL)
            if total >= 0 {
                if offset == total { break }
                if offset > total {
                    try? fm.removeItem(at: partURL)
                    throw Failure.discarded("the partial download is longer than the file")
                }
            }
            // Until the size is known, always exactly pieceBytes: the no-size
            // check below relies on it.
            let want = total >= 0 ? min(next, total - offset) : pieceBytes
            let base = offset
            let started = nowMs()
            let piece = try await fetch(offset, want, progress.map { p in { @Sendable bytes in p(base + bytes) } })
            let elapsedMs = nowMs() - started

            if piece.code != 0 {
                if let data = piece.data { try? fm.removeItem(at: data) }
                let message = piece.message ?? "code \(piece.code)"
                if piece.code == 400 && offset > 0 {
                    // The server rejects the range: the offset is at or past
                    // the end of its file. If the part already holds the whole
                    // file (the last attempt stopped after its last piece but
                    // before the check), finish it. Otherwise it cannot be
                    // right: start over next time.
                    if Self.matches(partURL, did: did) {
                        log("\(did.prefix(12)): the part file already holds the whole file")
                        try Self.move(partURL, to: outputURL)
                        return meta ?? DiskItem(id: did, size: offset)
                    }
                    try? fm.removeItem(at: partURL)
                    throw Failure.discarded("the server rejected the range at \(offset): \(message)")
                }
                next = pieceBytes // a failed piece: back to small pieces
                failures += 1
                if Self.retryable.contains(piece.code) && failures < Self.pieceAttempts {
                    log("\(did.prefix(12)): piece at \(offset) failed (\(piece.code) \(message)), retry \(failures) of \(Self.pieceAttempts - 1)")
                    try await Task.sleep(nanoseconds: retryDelayMs * UInt64(failures) * 1_000_000)
                    continue
                }
                log("\(did.prefix(12)): stopped at \(offset) bytes (\(piece.code) \(message)); the next download resumes there")
                throw Failure.stopped("code \(piece.code): \(message)")
            }

            failures = 0
            if let m = piece.meta { meta = m }
            let received = piece.data.map(Self.length(of:)) ?? 0
            let size = piece.meta?.size

            guard let size else {
                // A server that reports no size predates ranges and sent the
                // whole file. Before the size is known we always ask for a
                // whole piece, and a ranged server sends exactly that, so a
                // reply of another length can only be the whole file. One of
                // exactly a piece's length is the whole file only if it
                // hashes to the DID.
                if received == want && !(piece.data.map { Self.matches($0, did: did) } ?? false) {
                    if let data = piece.data { try? fm.removeItem(at: data) }
                    log("\(did.prefix(12)): no file size for the piece at \(offset); stopped, keeping \(offset) bytes")
                    throw Failure.stopped("the server reported no file size for the piece at \(offset)")
                }
                try Self.move(piece.data, to: partURL)
                total = received
                continue
            }
            // A reply as long as the file is the whole file: an old server
            // that ignored the range, or a file that fits in one piece.
            if received == size {
                try Self.move(piece.data, to: partURL)
                total = received
                continue
            }
            let expected = min(want, size - offset)
            if received != expected {
                if let data = piece.data { try? fm.removeItem(at: data) }
                log("\(did.prefix(12)): piece at \(offset) is \(received) bytes, expected \(expected); stopped, keeping \(offset) bytes")
                throw Failure.stopped("the piece at \(offset) is \(received) bytes, expected \(expected)")
            }
            try Self.append(piece.data, to: partURL)
            if let data = piece.data { try? fm.removeItem(at: data) }
            total = size
            let resized = nextPieceBytes(requested: want, received: received, elapsedMs: elapsedMs)
            if resized != next {
                log("\(did.prefix(12)): \(received) bytes took \(elapsedMs) ms; next pieces \(resized / 1024) KB")
            }
            next = resized
        }

        guard Self.matches(partURL, did: did) else {
            try? fm.removeItem(at: partURL)
            throw Failure.discarded("the downloaded bytes do not match the DID")
        }
        try Self.move(partURL, to: outputURL)
        log("\(did.prefix(12)): complete, \(total) bytes (\(resumedFrom) resumed)")
        return meta ?? DiskItem(id: did, size: total)
    }

    // MARK: - helpers

    static func length(of url: URL) -> Int64 {
        ((try? FileManager.default.attributesOfItem(atPath: url.path))?[.size] as? NSNumber)?.int64Value ?? 0
    }

    static func matches(_ url: URL, did: String) -> Bool {
        guard FileManager.default.fileExists(atPath: url.path),
              let hash = try? Hash.doubleSha256(fileAt: url) else { return false }
        return Hex.encode(hash).lowercased() == did.lowercased()
    }

    private static func move(_ from: URL?, to: URL) throws {
        let fm = FileManager.default
        try fm.createDirectory(at: to.deletingLastPathComponent(), withIntermediateDirectories: true)
        guard let from else {
            try? fm.removeItem(at: to)
            fm.createFile(atPath: to.path, contents: nil)
            return
        }
        if fm.fileExists(atPath: to.path) {
            _ = try fm.replaceItemAt(to, withItemAt: from)
        } else {
            try fm.moveItem(at: from, to: to)
        }
    }

    private static func append(_ piece: URL?, to part: URL) throws {
        guard let piece else { return }
        let fm = FileManager.default
        if !fm.fileExists(atPath: part.path) { fm.createFile(atPath: part.path, contents: nil) }
        let out = try FileHandle(forWritingTo: part)
        defer { try? out.close() }
        try out.seekToEnd()
        let input = try FileHandle(forReadingFrom: piece)
        defer { try? input.close() }
        while let chunk = try input.read(upToCount: 1 << 16), !chunk.isEmpty {
            try out.write(contentsOf: chunk)
        }
    }

    private func log(_ message: String) {
        FileHandle.standardError.write(Data("[DiskRangeDownloader] \(message)\n".utf8))
    }

    /// Whether a failed piece request never left this device for lack of a
    /// network (as opposed to a server that is down or slow).
    public static func isNetworkDown(_ error: Error) -> Bool {
        var current: Error? = error
        for _ in 0..<8 {
            guard let e = current else { return false }
            switch e {
            case let f as FapiClient.Failure:
                if case .underlying(let inner) = f { current = inner; continue }
                return false
            case let f as FudpClient.Failure:
                if case .transportClosed = f { return true }
                if case .underlying(let inner) = f { current = inner; continue }
                return false
            case let f as FudpConnection.Failure:
                switch f {
                case .openFailed(let inner), .sendFailed(let inner): current = inner; continue
                default: return false
                }
            case let f as FudpSocket.Failure:
                switch f {
                case .bindFailed(let inner), .sendFailed(let inner): current = inner; continue
                default: return false
                }
            case let u as URLError:
                return [.notConnectedToInternet, .networkConnectionLost, .dataNotAllowed,
                        .cannotFindHost, .dnsLookupFailed].contains(u.code)
            default:
                let ns = e as NSError
                if ns.domain == NSPOSIXErrorDomain {
                    return [Int(ENETDOWN), Int(ENETUNREACH)].contains(ns.code)
                }
                return "\(e)".contains("dns") || "\(e)".contains("Network is unreachable")
            }
        }
        return false
    }
}

/// One download per DID at a time in this process: they would share its
/// `.part`. An entry lives only while a download of that DID runs or waits.
actor DidGate {
    static let shared = DidGate()
    private var waiters: [String: [CheckedContinuation<Void, Never>]] = [:]

    func acquire(_ key: String) async {
        if waiters[key] == nil {
            waiters[key] = []
            return
        }
        await withCheckedContinuation { waiters[key, default: []].append($0) }
    }

    func release(_ key: String) {
        guard var queue = waiters[key] else { return }
        if queue.isEmpty {
            waiters[key] = nil
        } else {
            let next = queue.removeFirst()
            waiters[key] = queue
            next.resume()
        }
    }

    var activeCount: Int { waiters.count }

    /// Downloads of `key` waiting behind the running one (for tests).
    func waiting(_ key: String) -> Int { waiters[key]?.count ?? 0 }
}

private final class SweepOnce: @unchecked Sendable {
    private let lock = NSLock()
    private var done = false
    func run(_ body: () -> Void) {
        lock.lock()
        let first = !done
        done = true
        lock.unlock()
        if first { body() }
    }
}
