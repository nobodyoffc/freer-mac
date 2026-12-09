import Foundation
import FCCore

/// Surface that any FAPI-speaking client exposes. Extracted as a
/// protocol so domain-layer services can be unit-tested with an
/// in-process stub instead of needing a live FUDP server. ``FapiClient``
/// is the production conformance.
///
/// The protocol requirement has no default values (Swift doesn't allow
/// them on protocol requirements). Concrete conformers — like
/// ``FapiClient`` — supply defaults at the call site, so direct calls
/// on a typed `FapiClient` instance still get the friendly form.
/// Protocol-typed callers (`any FapiCalling`) pass everything
/// explicitly.
/// A FAPI connection that can ask its server to describe itself.
///
/// Every FAPI call is billed, so a FID whose prepaid balance has run out
/// cannot even look the server up — `base.search` answers 402 like
/// everything else. The PING/PONG exchange sits below the billing gate,
/// and a server answers one flagged `FLAG_WANT_PONG_INFO` with its
/// service advert: `{"services": [{sid, name, type, ver, dealerPubkey,
/// components, pricePerKB, minPayment, minCredit}]}` as UTF-8 JSON.
/// Empty data means the server advertised nothing.
public protocol PongInfoAsking: Sendable {
    func pongInfo(timeoutMs: Int) async throws -> Data
}

public protocol FapiCalling: Sendable {
    func call(
        api: String,
        params: Data?,
        fcdsl: Data?,
        binary: Data?,
        sid: String?,
        via: String?,
        maxCost: Int64?,
        timeoutMs: Int
    ) async throws -> FapiClient.Reply

    /// Upload streamed from a file on disk (`disk.put` / `disk.carve`).
    /// See ``FapiClient/callUploadingFile(api:params:sid:via:maxCost:fileURL:idleTimeoutMs:progress:)``.
    func callUploadingFile(
        api: String,
        params: Data?,
        sid: String?,
        via: String?,
        maxCost: Int64?,
        fileURL: URL,
        idleTimeoutMs: Int64,
        progress: (@Sendable (Int64, Int64) -> Void)?
    ) async throws -> FapiClient.Reply

    /// A call whose binary body is small enough to hold in memory and
    /// which the server checks against a content hash (`dock.put`).
    ///
    /// Distinct from ``call(api:params:fcdsl:binary:sid:via:maxCost:timeoutMs:)``
    /// only in that it can stamp `dataSize` and `dataHash` on the
    /// request, and distinct from
    /// ``callUploadingFile(api:params:sid:via:maxCost:fileURL:idleTimeoutMs:progress:)``
    /// in that it does not stream from disk. A chat message is a few
    /// kilobytes, so streaming it would be all cost and no benefit.
    ///
    /// **The caller supplies the hash**, because which hash is right is
    /// the *server endpoint's* business and the endpoints disagree:
    /// `disk.put` wants a double SHA-256 and `dock.put` wants a single
    /// one. Computing one here would mean picking a side.
    func callWithHashedBinary(
        api: String,
        params: Data?,
        binary: Data,
        dataHash: String?,
        sid: String?,
        via: String?,
        maxCost: Int64?,
        timeoutMs: Int
    ) async throws -> FapiClient.Reply

    /// Download whose binary body is written straight to a file
    /// (`disk.get`). See
    /// ``FapiClient/callDownloadingToFile(api:params:fcdsl:sid:via:maxCost:outputURL:idleTimeoutMs:progress:)``.
    func callDownloadingToFile(
        api: String,
        params: Data?,
        fcdsl: Data?,
        sid: String?,
        via: String?,
        maxCost: Int64?,
        outputURL: URL,
        idleTimeoutMs: Int64,
        progress: (@Sendable (Int64) -> Void)?
    ) async throws -> FapiClient.Reply
}

extension FapiCalling {
    /// Falls back to the plain binary call, **dropping the hash**.
    ///
    /// That is the right default for an in-process stub, which has no
    /// server to satisfy and wants to see the bytes. It would be the
    /// wrong behaviour for a real client, which is why ``FapiClient``
    /// overrides it — and why this is a separate method rather than an
    /// optional argument on `call`, where the silent drop would be
    /// invisible at the call site.
    public func callWithHashedBinary(
        api: String,
        params: Data? = nil,
        binary: Data,
        dataHash: String? = nil,
        sid: String? = nil,
        via: String? = nil,
        maxCost: Int64? = nil,
        timeoutMs: Int = 5_000
    ) async throws -> FapiClient.Reply {
        try await call(
            api: api, params: params, fcdsl: nil, binary: binary,
            sid: sid, via: via, maxCost: maxCost, timeoutMs: timeoutMs
        )
    }

    /// Clients that speak only the JSON call surface — in-process test
    /// stubs, mostly — inherit these and fail loudly rather than
    /// silently pretending a transfer happened.
    public func callUploadingFile(
        api: String,
        params: Data? = nil,
        sid: String? = nil,
        via: String? = nil,
        maxCost: Int64? = nil,
        fileURL: URL,
        idleTimeoutMs: Int64 = FapiClient.transferIdleTimeoutMs,
        progress: (@Sendable (Int64, Int64) -> Void)? = nil
    ) async throws -> FapiClient.Reply {
        throw FapiClient.Failure.fileTransferUnsupported(api: api)
    }

    public func callDownloadingToFile(
        api: String,
        params: Data? = nil,
        fcdsl: Data? = nil,
        sid: String? = nil,
        via: String? = nil,
        maxCost: Int64? = nil,
        outputURL: URL,
        idleTimeoutMs: Int64 = FapiClient.transferIdleTimeoutMs,
        progress: (@Sendable (Int64) -> Void)? = nil
    ) async throws -> FapiClient.Reply {
        throw FapiClient.Failure.fileTransferUnsupported(api: api)
    }
}

/// Application-layer FAPI client. Sits on top of ``FudpClient`` and
/// turns a single `(api, params, …)` call into:
///
/// 1. a fresh transport-level `messageId` (Int64) and FAPI-level `id`
///    (string),
/// 2. a `UnifiedCodec`-encoded REQUEST envelope,
/// 3. a send via FUDP (encrypts + frames + transmits),
/// 4. a wait for the matching RESPONSE envelope by transport
///    `messageId` plus a sanity check that
///    `response.requestId == request.id`.
///
/// **Concurrency:** one in-flight call at a time per `FapiClient` (the
/// underlying `FudpConnection.datagrams` stream is single-consumer).
/// Multiplexing concurrent calls would need a router task fanning out
/// to per-id continuations — added when a real workload demands it.
///
/// **Where to put this class:** sits in FCTransport beside
/// ``FudpClient`` because correlation lives at the wire layer. The
/// FCDomain layer wraps `FapiClient` with typed `WalletService`,
/// `KeysService`, etc. that supply concrete params/data shapes.
public final class FapiClient: FapiCalling {

    public enum Failure: Error, CustomStringConvertible {
        case unexpectedType(MessageType)
        case requestIdMismatch(sent: String, got: String)
        case codec(UnifiedCodec.Failure)
        case transportStatus(code: UInt16, body: String)
        case fileTransferUnsupported(api: String)
        case underlying(Error)

        public var description: String {
            switch self {
            case .unexpectedType(let t):
                return "FapiClient: expected RESPONSE, got \(t)"
            case let .requestIdMismatch(sent, got):
                return "FapiClient: response.requestId='\(got)' does not echo request.id='\(sent)'"
            case .codec(let inner):
                return "FapiClient: \(inner)"
            case let .transportStatus(code, body):
                return "FapiClient: transport status \(code) — \(body)"
            case .fileTransferUnsupported(let api):
                return "FapiClient: this client cannot stream files (\(api))"
            case .underlying(let e):
                return "FapiClient: \(e)"
            }
        }
    }

    public struct Reply: Sendable {
        public let response: FapiResponse
        public let binary: Data?
        public let messageId: Int64

        public init(response: FapiResponse, binary: Data?, messageId: Int64) {
            self.response = response
            self.binary = binary
            self.messageId = messageId
        }
    }

    public let fudp: FudpClient

    public init(fudp: FudpClient) {
        self.fudp = fudp
    }

    /// Send a FAPI call and wait for its response.
    ///
    /// - parameters:
    ///   - api: e.g. `"base.search"`, `"disk.put"`. Required by the server.
    ///   - params: opaque JSON for non-query endpoints. FAPI1V1 calls
    ///     this mutually exclusive with `fcdsl`; component specs
    ///     override that for their own methods, so nothing here
    ///     enforces it — see the note in the body.
    ///   - fcdsl: opaque JSON for query endpoints.
    ///   - binary: optional binary blob appended after the JSON header.
    ///     `dataSize` is auto-set when `binary` is non-nil.
    ///   - sid / via / maxCost: optional FAPI fields, see
    ///     ``FapiRequest`` for semantics.
    ///   - timeoutMs: how long to wait for the matching RESPONSE.
    @discardableResult
    public func call(
        api: String,
        params: Data? = nil,
        fcdsl: Data? = nil,
        binary: Data? = nil,
        sid: String? = nil,
        via: String? = nil,
        maxCost: Int64? = nil,
        timeoutMs: Int = 5_000
    ) async throws -> Reply {
        // **`params` and `fcdsl` together are not this layer's to
        // refuse.** FAPI1V1 §4 says a request "MUST NOT have both
        // `fcdsl` and `params` set simultaneously", and a guard here
        // once rejected the pair before it could reach the wire. But
        // the component specifications above it define methods that
        // take exactly that pair: FAPI13V1 §4.3 `dock.fetch` addresses
        // its mailboxes in `params.recipientIds` and pages them with
        // `fcdsl.sort` / `size` / `after`, request example included,
        // and the real servers answer it — as does Android, whose
        // `FapiClient.dockFetch` sets both. Enforcing the general rule
        // therefore silenced every incoming message in the app while
        // sending, which needs only `params`, went on working.
        //
        // An api-by-api allow-list would be the same bet placed again:
        // this client cannot know which component spec governs a name
        // it is merely passing through. The server validates its own
        // requests, and a 400 is the honest place to learn of one.
        let messageId = Int64.random(in: 1...Int64.max)
        let request = FapiRequest(
            id: FapiRequest.generateId(),
            api: api,
            sid: sid,
            via: via,
            fcdsl: fcdsl,
            params: params,
            dataSize: nil,
            dataHash: nil,
            maxCost: maxCost
        )
        return try await call(request: request, binary: binary, messageId: messageId, timeoutMs: timeoutMs)
    }

    /// The in-memory binary call, stamped with `dataSize` and the
    /// caller's `dataHash` — see
    /// ``FapiCalling/callWithHashedBinary(api:params:binary:dataHash:sid:via:maxCost:timeoutMs:)``.
    @discardableResult
    public func callWithHashedBinary(
        api: String,
        params: Data? = nil,
        binary: Data,
        dataHash: String? = nil,
        sid: String? = nil,
        via: String? = nil,
        maxCost: Int64? = nil,
        timeoutMs: Int = 5_000
    ) async throws -> Reply {
        let request = FapiRequest(
            id: FapiRequest.generateId(),
            api: api,
            sid: sid,
            via: via,
            fcdsl: nil,
            params: params,
            dataSize: Int64(binary.count),
            dataHash: dataHash,
            maxCost: maxCost
        )
        return try await call(request: request, binary: binary, timeoutMs: timeoutMs)
    }

    /// Lower-level entry point for callers that build the
    /// ``FapiRequest`` themselves (e.g. to set `dataHash` for
    /// integrity-checked uploads). Generates a fresh transport
    /// `messageId` if the caller doesn't supply one.
    @discardableResult
    public func call(
        request: FapiRequest,
        binary: Data? = nil,
        messageId: Int64 = Int64.random(in: 1...Int64.max),
        timeoutMs: Int = 5_000
    ) async throws -> Reply {
        // Three-layer wire format:
        //   AppMessageEnvelope.payload  =  RequestMessage.encode()
        //   RequestMessage.data         =  UnifiedCodec.encodeRequest(...)
        let unified: Data
        do {
            unified = try UnifiedCodec.encodeRequest(request, binary: binary)
        } catch let e as UnifiedCodec.Failure {
            throw Failure.codec(e)
        } catch {
            throw Failure.underlying(error)
        }
        // FUDP-layer routing sid. Defaults to "" — the server's
        // FapiServer routes by FapiRequest.api anyway, so the outer
        // sid is decorative for single-service deployments. Callers
        // who target a specific sid in a multi-service setup pass
        // it as `request.sid`; we forward that as the wrapper sid.
        let wrapperSid = request.sid ?? ""
        let wrapped = RequestMessage(sid: wrapperSid, data: unified).encode()

        // Send and receive are one exchange, and the mailbox underneath
        // serves one at a time — see ``FudpClient/exchanging(_:)``.
        let envelope = try await exchange(messageId: messageId) {
            try await fudp.send(AppMessageEnvelope(
                type: .request,
                messageId: messageId,
                payload: wrapped
            ))
            return try await fudp.receive(matching: messageId, timeoutMs: timeoutMs)
        }
        // One unwrap for every caller. This used to be a second copy
        // of ``decodeReply(envelope:request:messageId:)`` inline, which
        // is how the two came to disagree about what a non-success
        // status means — a fix applied to one left the other throwing.
        return try decodeReply(
            envelope: envelope, request: request, messageId: messageId
        )
    }
}

// MARK: - file transfer (Phase 8.4.1)

extension FapiClient {

    /// Baseline idle budget for file transfers. The effective budget
    /// grows with the transfer size (1 s per 100 KB, covering
    /// server-side hashing/storing), and is refreshed by ANY sign of
    /// life from the peer — ACKs while the upload drains, response
    /// bytes arriving — so only real silence times out.
    public static let transferIdleTimeoutMs: Int64 = 30_000

    /// Send a binary-operation request (`disk.put` / `disk.carve`)
    /// whose body is streamed from `fileURL` — two sequential passes
    /// over the file (hash, then send), never resident in memory.
    ///
    /// - parameters:
    ///   - progress: cumulative payload bytes handed to the network,
    ///     clamped to the file size.
    @discardableResult
    public func callUploadingFile(
        api: String,
        params: Data? = nil,
        sid: String? = nil,
        via: String? = nil,
        maxCost: Int64? = nil,
        fileURL: URL,
        idleTimeoutMs: Int64 = FapiClient.transferIdleTimeoutMs,
        progress: (@Sendable (Int64, Int64) -> Void)? = nil
    ) async throws -> Reply {
        let attrs: [FileAttributeKey: Any]
        do {
            attrs = try FileManager.default.attributesOfItem(atPath: fileURL.path)
        } catch {
            throw Failure.underlying(error)
        }
        let fileSize = (attrs[.size] as? NSNumber)?.int64Value ?? 0

        // Pass 1: content hash (the server verifies the upload against it).
        let dataHash: String
        do {
            dataHash = try Hash.doubleSha256(fileAt: fileURL)
                .map { String(format: "%02x", $0) }.joined()
        } catch {
            throw Failure.underlying(error)
        }

        let request = FapiRequest(
            id: FapiRequest.generateId(),
            api: api,
            sid: sid,
            via: via,
            params: params,
            dataSize: fileSize,
            dataHash: dataHash,
            maxCost: maxCost
        )

        let unifiedHeader: Data
        do {
            unifiedHeader = try UnifiedCodec.encodeRequestHeaderOnly(request)
        } catch let e as UnifiedCodec.Failure {
            throw Failure.codec(e)
        } catch {
            throw Failure.underlying(error)
        }
        // FUDP-layer wrapper prefix: varint(sidLen) + sid + unified
        // header. The file bytes complete the RequestMessage.data.
        let wrapperPrefix = RequestMessage(sid: request.sid ?? "", data: unifiedHeader).encode()

        let messageId = Int64.random(in: 1...Int64.max)
        let handle: FileHandle
        do {
            handle = try FileHandle(forReadingFrom: fileURL)
        } catch {
            throw Failure.underlying(error)
        }
        defer { try? handle.close() }

        // Pass 2: stream the request. Progress excludes the envelope/
        // header prefix so callers can render sent/total of the file.
        let prefixLen = Int64(wrapperPrefix.count)
        let fileProgress: (@Sendable (Int64) -> Void)?
        if let progress {
            fileProgress = { sent in
                progress(min(max(0, sent - prefixLen), fileSize), fileSize)
            }
        } else {
            fileProgress = nil
        }
        // Idle budget scaled by size: base + 1 s per 100 KB.
        let idleBudget = idleTimeoutMs + (fileSize / 102_400) * 1000
        // An upload holds the exchange for as long as it takes. That is
        // the honest cost of a single-consumer mailbox: a reply arriving
        // mid-upload would be dropped by the streaming send's own
        // receive loop anyway.
        let envelope = try await exchange(messageId: messageId) {
            try await fudpSend { fudp in
                try await fudp.sendMessageStreaming(
                    type: .request,
                    messageId: messageId,
                    payloadPrefix: wrapperPrefix,
                    fileHandle: handle,
                    fileLength: fileSize,
                    progress: fileProgress
                )
            }
            return try await receiveRefreshedByActivity(
                messageId: messageId, idleTimeoutMs: idleBudget)
        }
        return try decodeReply(envelope: envelope, request: request, messageId: messageId)
    }

    /// Perform a call whose response carries a large binary body
    /// (`disk.get`), writing the binary straight to `outputURL`. The
    /// transport spills oversized responses to a temp file and every
    /// decode layer slices rather than copies, so the content stays
    /// file-backed end to end. Returns the metadata reply (its
    /// `binary` is nil — the body is on disk).
    @discardableResult
    public func callDownloadingToFile(
        api: String,
        params: Data? = nil,
        fcdsl: Data? = nil,
        sid: String? = nil,
        via: String? = nil,
        maxCost: Int64? = nil,
        outputURL: URL,
        idleTimeoutMs: Int64 = FapiClient.transferIdleTimeoutMs,
        progress: (@Sendable (Int64) -> Void)? = nil
    ) async throws -> Reply {
        let request = FapiRequest(
            id: FapiRequest.generateId(),
            api: api,
            sid: sid,
            via: via,
            fcdsl: fcdsl,
            params: params,
            dataSize: nil,
            dataHash: nil,
            maxCost: maxCost
        )
        let unified: Data
        do {
            unified = try UnifiedCodec.encodeRequest(request, binary: nil)
        } catch let e as UnifiedCodec.Failure {
            throw Failure.codec(e)
        } catch {
            throw Failure.underlying(error)
        }
        let wrapped = RequestMessage(sid: request.sid ?? "", data: unified).encode()
        let messageId = Int64.random(in: 1...Int64.max)

        // The whole download is one exchange, and the inbound progress
        // handler is per-connection state, so it is installed and
        // cleared only while this call holds the exchange gate. Set
        // before the gate, it was overwritten by a download queued
        // behind this one and cleared by any download finishing ahead
        // of it — a video's bar sat still while its cover came down
        // the same connection.
        let envelope = try await exchange(messageId: messageId) {
            // Cumulative-progress adapter over the pump's per-chunk counts.
            if let progress {
                let counter = ByteCounter()
                fudp.setInboundProgressHandler { newBytes in
                    progress(counter.add(Int64(newBytes)))
                }
            } else {
                fudp.setInboundProgressHandler(nil)
            }
            defer { fudp.setInboundProgressHandler(nil) }
            try await fudpSend { fudp in
                try await fudp.send(AppMessageEnvelope(
                    type: .request,
                    messageId: messageId,
                    payload: wrapped
                ))
            }
            return try await receiveRefreshedByActivity(
                messageId: messageId, idleTimeoutMs: idleTimeoutMs)
        }
        let reply = try decodeReply(envelope: envelope, request: request, messageId: messageId)

        // Stream the binary body (possibly a file-mapped slice) into
        // the output file in bounded chunks.
        let binary = reply.binary ?? Data()
        // **Write beside the destination, then move it into place.**
        // Creating and truncating the destination first means a failure
        // partway through the write leaves the caller with neither the
        // new file nor the old one — and the old one may have been
        // perfectly good. A rename within the same directory is atomic,
        // so the destination either still holds what it held or holds
        // the whole download.
        let dir = outputURL.deletingLastPathComponent()
        let staging = dir.appendingPathComponent(
            ".\(outputURL.lastPathComponent).partial-\(UUID().uuidString)"
        )
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            FileManager.default.createFile(atPath: staging.path, contents: nil)
            let out = try FileHandle(forWritingTo: staging)
            var idx = binary.startIndex
            let step = 1 << 20
            while idx < binary.endIndex {
                let end = binary.index(idx, offsetBy: step, limitedBy: binary.endIndex) ?? binary.endIndex
                try out.write(contentsOf: binary[idx..<end])
                idx = end
            }
            try out.close()
            if FileManager.default.fileExists(atPath: outputURL.path) {
                _ = try FileManager.default.replaceItemAt(outputURL, withItemAt: staging)
            } else {
                try FileManager.default.moveItem(at: staging, to: outputURL)
            }
        } catch {
            try? FileManager.default.removeItem(at: staging)
            throw Failure.underlying(error)
        }

        return Reply(response: reply.response, binary: nil, messageId: messageId)
    }

    // MARK: - private plumbing

    /// One request/reply exchange. If it ends without the reply — timed
    /// out, cancelled, or the send failed — the request is given up in
    /// the transport too (``FudpClient/giveUp(messageId:)``): it must not
    /// be delivered later, and what arrived of its reply is dropped.
    private func exchange(
        messageId: Int64,
        _ body: () async throws -> AppMessageEnvelope
    ) async throws -> AppMessageEnvelope {
        try await fudp.exchanging {
            do {
                return try await body()
            } catch {
                await fudp.giveUp(messageId: messageId)
                throw error
            }
        }
    }

    /// The concrete `FudpClient`, needed for the streaming/progress
    /// surface that `FapiCalling` deliberately doesn't expose.
    private func fudpSend(_ body: (FudpClient) async throws -> Void) async throws {
        do {
            try await body(fudp)
        } catch let e as FudpClient.Failure {
            throw Failure.underlying(e)
        }
    }

    /// Wait for the matching RESPONSE with an idle-based deadline: the
    /// budget measures SILENCE, not wall time. `PeerConnection.touch()`
    /// runs on every valid inbound packet (ACKs included), so a slow
    /// but live transfer never times out mid-flight.
    private func receiveRefreshedByActivity(
        messageId: Int64,
        idleTimeoutMs: Int64
    ) async throws -> AppMessageEnvelope {
        let sliceMs = 1_000
        // The clock starts now — pre-send activity shouldn't count.
        var lastSeen = PeerConnection.currentTimeMillis()
        while true {
            do {
                return try await fudp.receive(matching: messageId, timeoutMs: sliceMs)
            } catch FudpClient.Failure.timeout {
                let activity = fudp.connection.lastActivityMs
                if activity > lastSeen { lastSeen = activity }
                if PeerConnection.currentTimeMillis() - lastSeen >= idleTimeoutMs {
                    throw Failure.underlying(FudpClient.Failure.timeout)
                }
            } catch let e as FudpClient.Failure {
                throw Failure.underlying(e)
            }
        }
    }

    /// Shared response unwrap: transport status → UnifiedCodec →
    /// requestId echo check. Slice-preserving throughout.
    private func decodeReply(
        envelope: AppMessageEnvelope,
        request: FapiRequest,
        messageId: Int64
    ) throws -> Reply {
        guard envelope.type == .response else {
            throw Failure.unexpectedType(envelope.type)
        }
        let outer: ResponseMessage
        do {
            outer = try ResponseMessage.parse(envelope.payload)
        } catch {
            throw Failure.underlying(error)
        }
        let response: FapiResponse
        let bin: Data?
        if outer.isSuccess {
            do {
                (response, bin) = try UnifiedCodec.decodeResponse(outer.data)
            } catch let e as UnifiedCodec.Failure {
                throw Failure.codec(e)
            } catch {
                throw Failure.underlying(error)
            }
        } else {
            // **A non-success status is not automatically a transport
            // failure.** The server answers a query that matched
            // nothing with status 404 and a complete, well-formed
            // FapiResponse in the body — `{"code":404,"message":"No
            // data found","bestHeight":…}` — and "no data found" is an
            // ordinary answer, not a broken connection.
            //
            // Throwing here discarded that body as a string, so every
            // empty search surfaced as a raw JSON dump in an error
            // banner, while the `code == 404 → empty page` handling
            // that every reader in FCDomain already carries could
            // never run: nothing downstream ever saw the response.
            //
            // So a body that decodes and carries a non-zero `code` is
            // handed up as a Reply and **the caller decides what the
            // code means** — which is where that decision belongs and
            // where it is already written down. Two things are still
            // refused: a body that will not decode (a proxy's HTML
            // error page, a plain string), which is a genuine
            // transport failure; and a body claiming `code: 0` under
            // an error status, which is a contradiction and must not
            // be promoted to success.
            guard let decoded = try? UnifiedCodec.decodeResponse(outer.data),
                  let code = decoded.0.code, code != 0
            else {
                let body = String(data: outer.data, encoding: .utf8) ?? "<\(outer.data.count) B binary>"
                throw Failure.transportStatus(code: outer.statusCode, body: body)
            }
            (response, bin) = decoded
        }
        if let sentId = request.id,
           let gotId = response.requestId,
           gotId != sentId {
            throw Failure.requestIdMismatch(sent: sentId, got: gotId)
        }
        return Reply(response: response, binary: bin, messageId: messageId)
    }
}

/// Tiny thread-safe accumulator for cumulative progress reporting.
private final class ByteCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var total: Int64 = 0

    func add(_ n: Int64) -> Int64 {
        lock.lock(); defer { lock.unlock() }
        total += n
        return total
    }
}
