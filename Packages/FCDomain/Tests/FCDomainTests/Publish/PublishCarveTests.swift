import XCTest
import FCCore
import FCTransport
@testable import FCDomain

/// The publish write path through `ActiveSession`, and the stores that
/// hold the results.
///
/// The assertions decode the **broadcast raw hex** rather than trusting
/// the builder: what a record ends up saying is whatever went into the
/// transaction, and every mismatch between the two — a wrong subject
/// field, a field silently dropped from an update — is invisible at the
/// builder and permanent on the chain.
final class PublishCarveTests: XCTestCase {

    private var baseDir: URL!
    private var manager: ConfigureManager!

    override func setUpWithError() throws {
        baseDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("PublishCarveTests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: baseDir, withIntermediateDirectories: true)
        manager = try ConfigureManager(baseDirectory: baseDir)
    }

    override func tearDownWithError() throws {
        manager = nil
        if let baseDir { try? FileManager.default.removeItem(at: baseDir) }
    }

    // MARK: - fixtures

    private func makeSession(fapi: any FapiCalling) throws -> ActiveSession {
        let configure = try manager.createConfigure(
            password: Data("publish-tests".utf8), kdfKind: .legacySha256
        )
        let info = try configure.addMain(
            privkey: Hash.sha256(Data("publisher".utf8)), label: "publisher"
        )
        return try configure.unlockMain(fid: info.fid, fapi: fapi)
    }

    private func cashDict(owner: String, txid: String, value: Int64) throws -> [String: Any] {
        let h160 = try FchAddress(fid: owner).hash160
        return [
            "id": try Cash.makeId(birthTxId: txid, birthIndex: 0),
            "owner": owner,
            "value": value,
            "type": "P2PKH",
            "birthTxId": txid,
            "birthIndex": 0,
            // Aged enough to satisfy the CD requirement. `bestHeight`
            // below is deliberately *past* `cddCheckHeight`, so these
            // carves exercise the coin-day rule rather than dodging it.
            "cd": 5,
            "lockScript": Cash.canonicalP2PKHLockScript(hash160: h160)
        ]
    }

    private func stage(
        _ mock: MockFapiClient,
        senderFid: String,
        txid: String = "text-txid-001",
        onBroadcast: @escaping @Sendable (String) -> Void = { _ in }
    ) throws {
        mock.responder = { call in
            switch call.api {
            case "base.cashValid":
                return try makeResponse(
                    data: [try self.cashDict(
                        owner: senderFid,
                        txid: String(repeating: "cd", count: 32),
                        value: 10_000_000
                    )],
                    bestHeight: 4_100_000
                )
            case "base.broadcastTx":
                let params = try JSONSerialization.jsonObject(with: call.params!) as? [String: Any]
                onBroadcast((params?["rawTx"] as? String) ?? "")
                return try makeResponse(data: txid)
            default:
                XCTFail("unexpected api: \(call.api)")
                return FapiResponse(code: 1, message: "unexpected")
            }
        }
    }

    // MARK: - publish

    /// A publish pays nobody, names no id of its own, and the record it
    /// returns is keyed by the carve's txid.
    func testPublishCarvesTheFeipAndTakesTheTxidAsItsId() async throws {
        let mock = MockFapiClient()
        let session = try makeSession(fapi: mock)
        let broadcast = Captured()
        try stage(mock, senderFid: session.mainFid, onBroadcast: { broadcast.value = $0 })

        let did = String(repeating: "ab", count: 32)
        let record = try await session.carveTextPublishOnChain(
            title: "Why Freecash", type: "essay", did: did, lang: "en",
            authors: ["FIDA"], format: "markdown", summary: "Short form."
        )

        let raw = Data(fromHex: try XCTUnwrap(broadcast.value))
        XCTAssertNotNil(raw.range(of: Data(#""sn":"21""#.utf8)))
        XCTAssertNotNil(raw.range(of: Data(#""name":"Text""#.utf8)))
        XCTAssertNotNil(raw.range(of: Data(#""op":"publish""#.utf8)))
        XCTAssertNotNil(raw.range(of: Data(#""title":"Why Freecash""#.utf8)))
        XCTAssertNotNil(raw.range(of: Data(#""did":"\#(did)""#.utf8)))
        XCTAssertNil(raw.range(of: Data("textId".utf8)), "rule 1: the client never names the id")

        XCTAssertEqual(record.id, "text-txid-001")
        XCTAssertEqual(record.publisher, session.liveFid)
        XCTAssertEqual(record.ver, "1")
        XCTAssertNil(record.onChain, "broadcast, not confirmed")
        XCTAssertEqual(record.lastHeight, TextsStore.unconfirmedHeight)
        XCTAssertEqual(try session.texts.get(id: "text-txid-001")?.title, "Why Freecash")
    }

    /// Carving a draft rekeys it to the txid: a record's id *is* its
    /// carve, so the row moves rather than gaining a second identity.
    func testCarvingADraftRekeysItToTheTxid() async throws {
        let mock = MockFapiClient()
        let session = try makeSession(fapi: mock)
        try stage(mock, senderFid: session.mainFid)

        let draft = TextRecord.createLocal(
            title: "Why Freecash", summary: "Short form.", publisher: session.liveFid
        )
        try session.texts.upsert(draft)
        XCTAssertEqual(try session.texts.drafts().count, 1)

        let carved = try await session.carveTextPublishOnChain(
            title: "Why Freecash", summary: "Short form.", draftId: draft.id
        )
        XCTAssertEqual(carved.id, "text-txid-001")
        XCTAssertNil(try session.texts.get(id: draft.id), "the draft key is gone")
        XCTAssertEqual(carved.ver, "1", "a promoted draft is a first edition")
        XCTAssertNil(carved.onChain)
        XCTAssertTrue(try session.texts.drafts().isEmpty)
    }

    /// The size guard runs before coin selection, so an oversize carve
    /// costs nothing and broadcasts nothing.
    func testAnOversizeCarveIsRefusedBeforeBroadcast() async throws {
        let mock = MockFapiClient()
        let session = try makeSession(fapi: mock)
        try stage(mock, senderFid: session.mainFid)

        do {
            _ = try await session.carveTextPublishOnChain(
                title: "t", summary: String(repeating: "x", count: TextFeip.maxOpReturnSize)
            )
            XCTFail("expected a throw")
        } catch {
            XCTAssertTrue(mock.recorded.isEmpty, "nothing may be spent or broadcast")
        }
    }

    // MARK: - update

    /// The reference parser copies nulls onto the entity, so an update
    /// that omits a field clears it. Every field the caller passed has
    /// to reach the transaction.
    func testAnUpdateResendsEveryFieldRatherThanClearingThem() async throws {
        let mock = MockFapiClient()
        let session = try makeSession(fapi: mock)
        let broadcast = Captured()
        try stage(mock, senderFid: session.mainFid, txid: "update-txid", onBroadcast: { broadcast.value = $0 })

        try session.texts.upsert(TextRecord(
            id: "T1", title: "Why Freecash", ver: "1", publisher: session.liveFid, onChain: true
        ))

        _ = try await session.carveTextUpdateOnChain(
            textId: "T1", title: "Why Freecash (rev 2)", type: "essay",
            did: "deadbeef", lang: "en", authors: ["FIDA"],
            format: "markdown", summary: "Expanded abstract."
        )

        let raw = Data(fromHex: try XCTUnwrap(broadcast.value))
        XCTAssertNotNil(raw.range(of: Data(#""op":"update""#.utf8)))
        XCTAssertNotNil(raw.range(of: Data(#""textId":"T1""#.utf8)))
        for fragment in [#""type":"essay""#, #""did":"deadbeef""#, #""lang":"en""#,
                         #""authors":["FIDA"]"#, #""format":"markdown""#,
                         #""summary":"Expanded abstract.""#] {
            XCTAssertNotNil(raw.range(of: Data(fragment.utf8)), "missing \(fragment)")
        }

        // The cached row shows the new edition without waiting for a block.
        let updated = try XCTUnwrap(try session.texts.get(id: "T1"))
        XCTAssertEqual(updated.ver, "2")
        XCTAssertEqual(updated.title, "Why Freecash (rev 2)")
        XCTAssertEqual(updated.lastTxId, "update-txid")
        XCTAssertEqual(updated.onChain, true, "the record is still as confirmed as it was")
    }

    /// A row whose `ver` the server never set (the pre-fix parser)
    /// still updates to a sane edition instead of crashing on a parse.
    func testAnUpdateOfARowWithNoVerBecomesEditionTwo() async throws {
        let mock = MockFapiClient()
        let session = try makeSession(fapi: mock)
        try stage(mock, senderFid: session.mainFid, txid: "update-txid")

        try session.texts.upsert(TextRecord(
            id: "T1", title: "t", ver: nil, publisher: session.liveFid, onChain: true
        ))
        _ = try await session.carveTextUpdateOnChain(textId: "T1", title: "t2")
        XCTAssertEqual(try session.texts.get(id: "T1")?.ver, "2")
    }

    // MARK: - delete / recover

    /// Deletion is soft at both ends: the op sets a flag, and the
    /// cached row keeps everything but that flag.
    func testDeleteFlipsTheFlagOnEveryNamedRow() async throws {
        let mock = MockFapiClient()
        let session = try makeSession(fapi: mock)
        let broadcast = Captured()
        try stage(mock, senderFid: session.mainFid, txid: "del-txid", onBroadcast: { broadcast.value = $0 })

        try session.texts.upsert(TextRecord(id: "T1", title: "a", publisher: session.liveFid, onChain: true))
        try session.texts.upsert(TextRecord(id: "T2", title: "b", publisher: session.liveFid, onChain: true))

        _ = try await session.carveTextDeleteOnChain(textIds: ["T1", "T2"])

        let raw = Data(fromHex: try XCTUnwrap(broadcast.value))
        XCTAssertNotNil(raw.range(of: Data(#""op":"delete""#.utf8)))
        XCTAssertNotNil(raw.range(of: Data(#""textIds":["T1","T2"]"#.utf8)))
        XCTAssertEqual(try session.texts.get(id: "T1")?.deleted, true)
        XCTAssertEqual(try session.texts.get(id: "T2")?.deleted, true)
        XCTAssertEqual(try session.texts.get(id: "T1")?.title, "a", "a delete is not an erase")
    }

    /// Recover is delete with one boolean flipped at both ends, which
    /// is why they share a private carve — and why it is worth pinning
    /// that the op name changes with the flag.
    func testRecoverClearsTheFlagOnOnlyTheNamedRow() async throws {
        let mock = MockFapiClient()
        let session = try makeSession(fapi: mock)
        let broadcast = Captured()
        try stage(mock, senderFid: session.mainFid, txid: "rec-txid", onBroadcast: { broadcast.value = $0 })

        try session.texts.upsert(TextRecord(id: "T1", title: "a", publisher: session.liveFid, deleted: true, onChain: true))
        try session.texts.upsert(TextRecord(id: "T2", title: "b", publisher: session.liveFid, deleted: true, onChain: true))

        _ = try await session.carveTextRecoverOnChain(textIds: ["T1"])

        let raw = Data(fromHex: try XCTUnwrap(broadcast.value))
        XCTAssertNotNil(raw.range(of: Data(#""op":"recover""#.utf8)))
        XCTAssertNotNil(raw.range(of: Data(#""textIds":["T1"]"#.utf8)))
        XCTAssertEqual(try session.texts.get(id: "T1")?.deleted, false)
        XCTAssertEqual(try session.texts.get(id: "T2")?.deleted, true, "only what was named")
    }

    // MARK: - remark

    /// `onId` is the target's **record id**, and the subject field is
    /// `remarkId` — the two places a copy of the Text file would be
    /// wrong in a way nothing else catches.
    func testARemarkAnchorsToTheTargetsRecordId() async throws {
        let mock = MockFapiClient()
        let session = try makeSession(fapi: mock)
        let broadcast = Captured()
        try stage(mock, senderFid: session.mainFid, txid: "remark-txid", onBroadcast: { broadcast.value = $0 })

        let remark = try await session.carveRemarkPublishOnChain(
            title: "Errata for section 3", onId: "text-txid-001",
            did: "cafebabe", summary: "Suggested correction."
        )

        let raw = Data(fromHex: try XCTUnwrap(broadcast.value))
        XCTAssertNotNil(raw.range(of: Data(#""sn":"22""#.utf8)))
        XCTAssertNotNil(raw.range(of: Data(#""name":"Remark""#.utf8)))
        XCTAssertNotNil(raw.range(of: Data(#""onId":"text-txid-001""#.utf8)))
        XCTAssertNil(raw.range(of: Data("remarkId".utf8)), "publish never names its own id")
        // The envelope's own `"type":"FEIP"` is the only `type` a
        // remark carve may contain — a second one would mean the Text
        // builder had been copied into this file.
        XCTAssertEqual(
            String(data: raw, encoding: .isoLatin1)?.components(separatedBy: #""type""#).count, 2,
            "a remark has no type of its own"
        )

        XCTAssertEqual(remark.id, "remark-txid")
        XCTAssertEqual(remark.onId, "text-txid-001")
        XCTAssertEqual(remark.rootId, "text-txid-001", "a remark on a work heads the work's thread")
        XCTAssertEqual(try session.remarks.all(on: "text-txid-001").count, 1)
    }

    func testRemarkUpdateNamesTheRemarkAndCarriesNoTarget() async throws {
        let mock = MockFapiClient()
        let session = try makeSession(fapi: mock)
        let broadcast = Captured()
        try stage(mock, senderFid: session.mainFid, txid: "r-upd", onBroadcast: { broadcast.value = $0 })

        try session.remarks.upsert(Remark(
            id: "R1", title: "Errata", ver: "1", onId: "T1",
            publisher: session.liveFid, onChain: true
        ))
        _ = try await session.carveRemarkUpdateOnChain(
            remarkId: "R1", title: "Errata (v2)"
        )

        let raw = Data(fromHex: try XCTUnwrap(broadcast.value))
        XCTAssertNotNil(raw.range(of: Data(#""remarkId":"R1""#.utf8)))
        XCTAssertNil(raw.range(of: Data(#""onId""#.utf8)), "onId is fixed at publish")
        XCTAssertEqual(try session.remarks.get(id: "R1")?.ver, "2")
        XCTAssertEqual(try session.remarks.get(id: "R1")?.onId, "T1")
    }

    /// A reply joins its parent's thread before any block has seen it,
    /// stamped with the rootId the indexer will give it.
    func testAReplyIsStampedWithItsParentsThread() async throws {
        let mock = MockFapiClient()
        let session = try makeSession(fapi: mock)
        try stage(mock, senderFid: session.mainFid, txid: "reply-txid", onBroadcast: { _ in })

        try session.remarks.upsert(Remark(
            id: "R1", title: "Errata", onId: "T1", rootId: "T1", depth: 1, publisher: "someone", onChain: true
        ))
        let reply = try await session.carveRemarkPublishOnChain(title: "Agreed", onId: "R1")

        XCTAssertEqual(reply.onId, "R1")
        XCTAssertEqual(reply.rootId, "T1")
        XCTAssertEqual(reply.depth, 2)
        XCTAssertEqual(try session.remarks.thread(root: "T1").map(\.id), ["R1", "reply-txid"])
    }

    func testRemarkDeleteUsesRemarkIds() async throws {
        let mock = MockFapiClient()
        let session = try makeSession(fapi: mock)
        let broadcast = Captured()
        try stage(mock, senderFid: session.mainFid, txid: "r-del", onBroadcast: { broadcast.value = $0 })

        try session.remarks.upsert(Remark(id: "R1", onId: "T1", publisher: session.liveFid, onChain: true))
        _ = try await session.carveRemarkDeleteOnChain(remarkIds: ["R1"])

        let raw = Data(fromHex: try XCTUnwrap(broadcast.value))
        XCTAssertNotNil(raw.range(of: Data(#""remarkIds":["R1"]"#.utf8)))
        XCTAssertNil(raw.range(of: Data("textIds".utf8)))
        XCTAssertEqual(try session.remarks.get(id: "R1")?.deleted, true)
    }

    // MARK: - the stores

    /// A refresh replaces chain copies and must never touch a draft —
    /// the draft is the only copy of work nobody has paid to publish.
    func testARefreshDropsStaleChainRowsAndKeepsDrafts() throws {
        let mock = MockFapiClient()
        let session = try makeSession(fapi: mock)

        let draft = TextRecord.createLocal(title: "unsent", publisher: session.liveFid)
        try session.texts.upsert(draft)
        try session.texts.upsert(TextRecord(id: "T1", title: "old", onChain: true))

        _ = try session.texts.replaceChainRows(with: [
            TextRecord(id: "T2", title: "new", onChain: true)
        ])

        XCTAssertNil(try session.texts.get(id: "T1"), "a row the chain no longer returns is dropped")
        XCTAssertNotNil(try session.texts.get(id: "T2"))
        XCTAssertNotNil(try session.texts.get(id: draft.id), "a draft survives every refresh")
    }

    /// **A page is not the shelf.** A refresh that fetched only the
    /// first page cannot tell a row it did not ask for from a row the
    /// chain dropped, and pruning on that turned a cache of hundreds
    /// into the latest pageful — every refresh, until nothing older
    /// than one page survived offline.
    func testAPartialRefreshDoesNotPruneTheRestOfTheCache() throws {
        let mock = MockFapiClient()
        let session = try makeSession(fapi: mock)

        for i in 1...5 {
            try session.texts.upsert(TextRecord(id: "T\(i)", title: "old \(i)", onChain: true))
        }

        // The newest two, as a first page with more behind it.
        _ = try session.texts.replaceChainRows(
            with: [
                TextRecord(id: "T5", title: "new 5", onChain: true),
                TextRecord(id: "T4", title: "new 4", onChain: true),
            ],
            complete: false
        )

        XCTAssertEqual(
            Set(try session.texts.all().map(\.id)), ["T1", "T2", "T3", "T4", "T5"],
            "the pages we did not fetch are still ours"
        )
        XCTAssertEqual(try session.texts.get(id: "T5")?.title, "new 5", "and the page we did fetch wins")
    }

    /// **A carve waiting for a block is paid for.** `onChain` nil means
    /// broadcast-unconfirmed, so the indexer has nothing to return yet
    /// and its silence proves nothing. Pruning those made the record
    /// vanish on the refresh that followed the broadcast — the one the
    /// pane fires immediately.
    func testARefreshKeepsACarveTheIndexerHasNotSeenYet() throws {
        let mock = MockFapiClient()
        let session = try makeSession(fapi: mock)

        try session.texts.upsert(TextRecord(id: "T1", title: "confirmed", onChain: true))
        try session.texts.upsert(TextRecord(id: "TX", title: "just broadcast", onChain: nil))

        // A complete refresh, from an indexer that has not caught up.
        _ = try session.texts.replaceChainRows(
            with: [TextRecord(id: "T1", title: "confirmed", onChain: true)],
            complete: true
        )

        XCTAssertNotNil(
            try session.texts.get(id: "TX"),
            "the carve the user just paid for must not disappear under them"
        )
    }

    // MARK: - locas

    private let diskA = "(sid)" + String(repeating: "aa", count: 32)
    private let diskB = "(sid)" + String(repeating: "bb", count: 32)

    /// Register `did` as a HAT the way an upload leaves it: with the
    /// DISK it went to among its locations.
    private func seedHat(_ session: ActiveSession, did: String, locas: [String]) throws {
        let now = Hat.currentTimeMillis()
        _ = try session.hats.upsert(Hat(
            born: now, last: now, name: "body", types: ["text/plain"],
            state: .active, locas: locas, id: did
        ))
    }

    /// A publish lists where its body was uploaded, so a reader who
    /// shares no DISK with the publisher can still fetch it. A local
    /// path is nobody else's business and stays off the chain.
    func testAPublishCarvesTheDisksItsBodyWasUploadedTo() async throws {
        let mock = MockFapiClient()
        let session = try makeSession(fapi: mock)
        let broadcast = Captured()
        try stage(mock, senderFid: session.mainFid, onBroadcast: { broadcast.value = $0 })
        let did = String(repeating: "ab", count: 32)
        try seedHat(session, did: did, locas: ["local:///tmp/body.txt", diskA])

        let record = try await session.carveTextPublishOnChain(title: "Why Freecash", did: did)

        let raw = Data(fromHex: try XCTUnwrap(broadcast.value))
        XCTAssertNotNil(raw.range(of: Data(#""locas":["\#(diskA)"]"#.utf8)))
        XCTAssertNil(raw.range(of: Data("local://".utf8)))
        XCTAssertEqual(record.locas, [diskA])
    }

    /// No body, or a body never uploaded: no `locas` key at all, rather
    /// than an empty list spending OP_RETURN bytes on saying nothing.
    func testAPublishWithNoUploadedBodyCarvesNoLocas() async throws {
        let mock = MockFapiClient()
        let session = try makeSession(fapi: mock)
        let broadcast = Captured()
        try stage(mock, senderFid: session.mainFid, onBroadcast: { broadcast.value = $0 })

        _ = try await session.carveTextPublishOnChain(
            title: "Why Freecash", did: String(repeating: "ab", count: 32)
        )

        let raw = Data(fromHex: try XCTUnwrap(broadcast.value))
        XCTAssertNil(raw.range(of: Data("locas".utf8)))
    }

    /// The parser replaces `locas` with the update's value, so an edit
    /// that leaves the body alone must resend the list it already had —
    /// including entries this Mac did not add — or the edit silently
    /// strips the mirrors.
    func testAnUpdateOfTheSameBodyResendsItsLocas() async throws {
        let mock = MockFapiClient()
        let session = try makeSession(fapi: mock)
        let broadcast = Captured()
        try stage(mock, senderFid: session.mainFid, txid: "update-txid", onBroadcast: { broadcast.value = $0 })
        let did = String(repeating: "ab", count: 32)
        try seedHat(session, did: did, locas: [diskA])
        try session.texts.upsert(TextRecord(
            id: "T1", title: "Old", ver: "1", did: did, locas: [diskB],
            publisher: session.liveFid, onChain: true
        ))

        _ = try await session.carveTextUpdateOnChain(textId: "T1", title: "New", did: did)

        let raw = Data(fromHex: try XCTUnwrap(broadcast.value))
        XCTAssertNotNil(raw.range(of: Data(#""locas":["\#(diskB)","\#(diskA)"]"#.utf8)))
        XCTAssertEqual(try session.texts.get(id: "T1")?.locas, [diskB, diskA])
    }

    /// A new body is new bytes: the old list said where the *old* bytes
    /// were, and resending it would point readers at servers that never
    /// held the new ones.
    func testAnUpdateWithANewBodyDropsTheOldLocas() async throws {
        let mock = MockFapiClient()
        let session = try makeSession(fapi: mock)
        let broadcast = Captured()
        try stage(mock, senderFid: session.mainFid, txid: "update-txid", onBroadcast: { broadcast.value = $0 })
        let newDid = String(repeating: "cd", count: 32)
        try seedHat(session, did: newDid, locas: [diskA])
        try session.texts.upsert(TextRecord(
            id: "T1", title: "Old", ver: "1", did: String(repeating: "ab", count: 32),
            locas: [diskB], publisher: session.liveFid, onChain: true
        ))

        _ = try await session.carveTextUpdateOnChain(textId: "T1", title: "New", did: newDid)

        let raw = Data(fromHex: try XCTUnwrap(broadcast.value))
        XCTAssertNotNil(raw.range(of: Data(#""locas":["\#(diskA)"]"#.utf8)))
        XCTAssertNil(raw.range(of: Data(diskB.utf8)))
    }

    /// An upload tagged with the server's address is carved as the SID
    /// of the DISK running there, learned from the server's own advert:
    /// a carve is permanent, and an address goes stale when a server
    /// moves while a SID is re-resolved.
    func testAnAddressLocaIsCarvedAsTheSidTheServerAdvertises() async throws {
        let mock = MockFapiClient()
        let session = try makeSession(fapi: mock)
        let broadcast = Captured()
        try stage(mock, senderFid: session.mainFid, onBroadcast: { broadcast.value = $0 })
        let server = "fudp://fapi.example.org:8500"
        _ = try session.preferences.update { $0.preferredFapiService = server }
        let diskSid = String(repeating: "5d", count: 32)
        mock.pongInfoData = Data(#"{"services":[{"sid":"\#(diskSid)","type":"FAPI@No1_NrC7","components":["DISK@No1_NrC7"]}]}"#.utf8)
        let did = String(repeating: "ab", count: 32)
        try seedHat(session, did: did, locas: [server])

        let record = try await session.carveMediaPublishOnChain(kind: .video, title: "Clip", did: did)

        let raw = Data(fromHex: try XCTUnwrap(broadcast.value))
        XCTAssertNotNil(raw.range(of: Data(#""locas":["(sid)\#(diskSid)"]"#.utf8)))
        XCTAssertNil(raw.range(of: Data("fudp://".utf8)))
        XCTAssertEqual(record.locas, ["(sid)" + diskSid])
    }

    /// When nobody can say which DISK runs at the address, the address
    /// itself is carved: less durable, still a valid location.
    func testAnAddressWithNoKnownSidIsCarvedAsIs() async {
        let mock = MockFapiClient()
        guard let session = try? makeSession(fapi: mock) else { return XCTFail("session") }
        let server = "fudp://fapi.example.org:8500"
        _ = try? session.preferences.update { $0.preferredFapiService = server }
        // No advert, and the chain search finds no DISK at this address.
        mock.responder = { _ in try makeResponse(data: [[String: Any]]()) }

        let carved = await session.carveFormLocas([server, diskA])
        XCTAssertEqual(carved, [server, diskA])
    }

    /// Media and remarks carve `locas` by the same rule as text.
    func testMediaAndRemarkPublishesCarveLocasToo() async throws {
        let did = String(repeating: "ab", count: 32)
        let fragment = Data(#""locas":["\#(diskA)"]"#.utf8)
        // A session per carve: the staged cash is spent by the first.
        func fresh() throws -> (ActiveSession, Captured) {
            let mock = MockFapiClient()
            let session = try makeSession(fapi: mock)
            let broadcast = Captured()
            try stage(mock, senderFid: session.mainFid, onBroadcast: { broadcast.value = $0 })
            try seedHat(session, did: did, locas: [diskA])
            return (session, broadcast)
        }

        var (session, broadcast) = try fresh()
        let image = try await session.carveMediaPublishOnChain(kind: .image, title: "Photo", did: did)
        XCTAssertNotNil(Data(fromHex: try XCTUnwrap(broadcast.value)).range(of: fragment))
        XCTAssertEqual(image.locas, [diskA])

        manager = try ConfigureManager(baseDirectory: baseDir.appendingPathComponent("second"))
        (session, broadcast) = try fresh()
        let remark = try await session.carveRemarkPublishOnChain(
            title: "Note", onId: String(repeating: "ef", count: 32), did: did
        )
        XCTAssertNotNil(Data(fromHex: try XCTUnwrap(broadcast.value)).range(of: fragment))
        XCTAssertEqual(remark.locas, [diskA])
    }
}

/// The broadcast raw hex, captured out of the mock's responder. One per
/// test file, matching the other carve suites.
private final class Captured: @unchecked Sendable {
    var value: String?
}
