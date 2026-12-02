import XCTest
import FCCore
import FCTransport
import FCStorage
@testable import FCDomain

/// Routing the traffic that is not a message: room notifications, key
/// shares and key requests.
///
/// Everything here used to be counted and dropped by the courier, so
/// these tests are also the proof that a room invitation arrives at all.
final class SignalRouterTests: XCTestCase {

    private var baseDir: URL!
    private var manager: ConfigureManager!
    private var configure: ConfigureSession!
    private var session: ActiveSession!

    /// We are Alice. Bob owns the room; Carol is a member; Mallory is
    /// not.
    private let alicePriv = Data(repeating: 0xA1, count: 32)
    private let bobPriv = Data(repeating: 0xB2, count: 32)
    private let carolPriv = Data(repeating: 0xC3, count: 32)
    private let bob = "F-bob"
    private let carol = "F-carol"
    private let mallory = "F-mallory"
    private let roomId = "room_b4c9a1f2e8d73065b4c9"

    private let t0 = Date(timeIntervalSince1970: 1_755_100_000)
    private func at(_ seconds: TimeInterval) -> Date { t0.addingTimeInterval(seconds) }

    override func setUpWithError() throws {
        baseDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("SignalRouterTests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: baseDir, withIntermediateDirectories: true)

        manager = try ConfigureManager(baseDirectory: baseDir)
        configure = try manager.createConfigure(password: Data("pwd".utf8), kdfKind: .legacySha256)
        let info = try configure.addMain(privkey: alicePriv, label: "A")
        session = try configure.unlockMain(fid: info.fid, fapi: MockFapiClient())
    }

    override func tearDownWithError() throws {
        session = nil
        configure = nil
        manager = nil
        if let baseDir { try? FileManager.default.removeItem(at: baseDir) }
    }

    private var me: String { session.liveFid }

    private func pubkey(_ privkey: Data) throws -> Data {
        try Secp256k1.publicKey(fromPrivateKey: privkey)
    }

    private func router() throws -> SignalRouter {
        SignalRouter(
            rooms: session.rooms,
            teams: session.teams,
            symkeys: session.symkeys,
            invites: session.roomInvites,
            roomService: try session.roomService,
            roomConversations: session.roomConversations,
            privkey: alicePriv,
            pubkeys: { fid in
                switch fid {
                case self.bob: return try self.pubkey(self.bobPriv)
                case self.carol: return try self.pubkey(self.carolPriv)
                // Our own FID resolves too, as it does in the app: a
                // request from our other device is a request from us.
                case self.me: return try self.pubkey(self.alicePriv)
                default: return nil
                }
            },
            keyAsks: session.keyAsks
        )
    }

    /// A room Bob owns, that we and Carol are in.
    private func bobsRoom() throws {
        try session.rooms.upsert(
            Room(owner: bob, name: "Bob's place", members: [bob, me, carol], id: roomId)
        )
    }

    /// A `SYMKEY` delivery as `sender` would build it, sealed to us.
    ///
    /// `answering` is the request id it echoes, which is what FIMP §4.2
    /// matches a non-owner's key against; a delivery built without one is
    /// an unsolicited push.
    private func share(
        _ key: Data, version: Int64, for entityId: String, from sender: String,
        answering requestId: String? = "0000000000009001"
    ) throws -> ImMessage {
        let cipher = try AsyOneWayCipher.encrypt(
            plaintext: key, toPubkey: try pubkey(alicePriv)
        )
        var m = ImMessage.symkey(
            type: .p2p, from: sender, to: me,
            symkeyData: SymkeyShare.payload(entityId: entityId, cipher: cipher),
            version: version, now: t0
        )
        m.id = ImMessage.hexId(fudpId: 9_001)
        m.requestId = requestId
        return m
    }

    // MARK: - key shares

    func testAKeyForARoomWeAreInIsStored() throws {
        try bobsRoom()
        let key = Data(repeating: 0x7E, count: 32)

        let outcome = try router().route(
            try share(key, version: 1, for: roomId, from: bob), as: me, now: at(10)
        )
        XCTAssertEqual(outcome.learnedKeyFor, roomId)
        XCTAssertEqual(try session.symkeys.keys(for: roomId, version: 1).first, key)
    }

    /// **A key for something we are not in is not a key we want.** It
    /// would sit in the store forever, and taking it is how a room
    /// nobody invited us to appears out of nowhere.
    func testAKeyForAnEntityWeAreNotInIsRefused() throws {
        let outcome = try router().route(
            try share(Data(repeating: 0x01, count: 32), version: 1, for: roomId, from: mallory),
            as: me, now: at(10)
        )
        XCTAssertNil(outcome.learnedKeyFor)
        XCTAssertFalse(try session.symkeys.has(entityId: roomId))
    }

    /// **Nobody replaces a key we hold — not even the owner.**
    ///
    /// The rule this replaces granted the owner an overwrite, and that
    /// was the only thing in the app that could destroy history: the
    /// displaced key was the sole copy of what opened the messages sealed
    /// under it. A key that differs from one we hold at the same version
    /// is now kept beside it, and opening tries each, so a bogus key is a
    /// candidate that fails its AES-GCM tag rather than a loss.
    ///
    /// Who may push at all is the check that remains, and it admits
    /// three senders and no fourth — see
    /// ``SignalRouter/admits(version:for:from:as:answering:)``.
    func testNobodyReplacesAKeyWeAlreadyHold() throws {
        try bobsRoom()
        let original = Data(repeating: 0x7E, count: 32)
        _ = try session.symkeys.store(original, for: roomId, version: 1)

        // Bob owns the room, so his key is admitted unasked — and it is
        // added beside the one we hold, not substituted for it.
        let bobs = Data(repeating: 0xAB, count: 32)
        _ = try router().route(
            try share(bobs, version: 1, for: roomId, from: bob), as: me, now: at(20)
        )

        XCTAssertEqual(
            Set(try session.symkeys.keys(for: roomId, version: 1)), [original, bobs],
            "the owner adds a key; nobody replaces one"
        )
        XCTAssertEqual(try session.symkeys.versions(for: roomId), [1], "still one version")
    }

    /// FIMP §4.2. A member who was not asked has no business writing to
    /// the store that decides what this device can read — and since
    /// nothing is overwritten, admitting them would let any member add
    /// rows to any other member's key store indefinitely.
    func testAnUnsolicitedKeyFromANonOwnerIsDropped() throws {
        try bobsRoom()
        let carols = Data(repeating: 0xEE, count: 32)

        // A push carrying no request id at all.
        let pushed = try router().route(
            try share(carols, version: 4, for: roomId, from: carol, answering: nil),
            as: me, now: at(10)
        )
        XCTAssertNil(pushed.learnedKeyFor)

        // And one carrying an id that matches no request we made. FIMP
        // §4.2: solicitation is never inferred from the mere presence of
        // a `requestId`.
        let claimed = try router().route(
            try share(carols, version: 4, for: roomId, from: carol), as: me, now: at(20)
        )
        XCTAssertNil(claimed.learnedKeyFor)
        XCTAssertFalse(try session.symkeys.has(entityId: roomId, version: 4))
    }

    /// The same key from the same member, once we asked for it. Without
    /// this, a member's answer is indistinguishable from a push and every
    /// recovery that did not involve the owner would fail.
    func testTheSameKeyIsStoredOnceWeHaveAskedForIt() throws {
        try bobsRoom()
        let carols = Data(repeating: 0xEE, count: 32)
        let answer = try share(carols, version: 4, for: roomId, from: carol)
        let requestId = try XCTUnwrap(answer.requestId)

        try session.keyAsks.record(
            entityId: roomId, version: 4, kind: .symkey,
            sent: [(fid: carol, requestId: requestId)], now: at(5)
        )

        let outcome = try router().route(answer, as: me, now: at(10))
        XCTAssertEqual(outcome.learnedKeyFor, roomId)
        XCTAssertEqual(try session.symkeys.keys(for: roomId, version: 4), [carols])
        XCTAssertNil(
            try session.keyAsks.ask(entityId: roomId, version: 4),
            "answered, so it stops being outstanding"
        )
    }

    /// An answer naming a version we did not ask about is not an answer.
    /// Admitting it on the strength of a matching id would let one
    /// request buy a member the right to write any version it liked.
    func testAnAnswerForAVersionWeDidNotAskAboutIsDropped() throws {
        try bobsRoom()
        let answer = try share(Data(repeating: 0xEE, count: 32), version: 9, for: roomId, from: carol)
        try session.keyAsks.record(
            entityId: roomId, version: 4, kind: .symkey,
            sent: [(fid: carol, requestId: try XCTUnwrap(answer.requestId))], now: at(5)
        )

        _ = try router().route(answer, as: me, now: at(10))
        XCTAssertFalse(try session.symkeys.has(entityId: roomId, version: 9))
        XCTAssertNotNil(try session.keyAsks.ask(entityId: roomId, version: 4), "still waiting")
    }

    /// Our own other device, unasked. The signature proves the sender
    /// holds this identity's prikey, and a second Mac signed in here is
    /// the only copy of the key a reinstalled owner has.
    func testAKeyFromOurOwnIdentityIsAdmittedUnasked() throws {
        try bobsRoom()
        let key = Data(repeating: 0x5A, count: 32)

        let outcome = try router().route(
            try share(key, version: 4, for: roomId, from: me), as: me, now: at(10)
        )
        XCTAssertEqual(outcome.learnedKeyFor, roomId)
        XCTAssertEqual(try session.symkeys.keys(for: roomId, version: 4), [key])
    }

    /// A rotation is additive, so a new version from anyone in the room
    /// lands without touching the old one.
    func testANewVersionIsStoredBesideTheOldOne() throws {
        try bobsRoom()
        let v1 = Data(repeating: 0x11, count: 32)
        _ = try session.symkeys.store(v1, for: roomId, version: 1)

        let v2 = Data(repeating: 0x22, count: 32)
        _ = try router().route(
            try share(v2, version: 2, for: roomId, from: bob), as: me, now: at(10)
        )
        XCTAssertEqual(try session.symkeys.keys(for: roomId, version: 1).first, v1)
        XCTAssertEqual(try session.symkeys.keys(for: roomId, version: 2).first, v2)
    }

    // MARK: - key requests

    private func request(for entityId: String, from sender: String) -> ImMessage {
        var m = KeyExchange.request(entityId: entityId, from: sender, to: me, now: t0)
        m.id = ImMessage.hexId(fudpId: 9_100)
        m.requestId = m.id  // as namedAsking() builds it
        return m
    }

    /// A member who lost the key asks, and we answer with one sealed to
    /// them — the reply is *queued*, not sent, so it goes out with
    /// everything else.
    func testAMemberAskingForAKeyIsAnswered() throws {
        try bobsRoom()
        let key = Data(repeating: 0x5A, count: 32)
        _ = try session.symkeys.store(key, for: roomId, version: 3)

        let outcome = try router().route(request(for: roomId, from: carol), as: me, now: at(10))
        let reply = try XCTUnwrap(outcome.outbound.first)
        XCTAssertEqual(reply.contentType, .symkey)
        XCTAssertEqual(reply.targetId, carol)
        XCTAssertEqual(reply.symkeyVersion, 3)

        // What travels is the key, sealed so only Carol can open it.
        let (entityId, cipher) = try XCTUnwrap(SymkeyShare.parse(try XCTUnwrap(reply.content)))
        XCTAssertEqual(entityId, roomId)
        XCTAssertEqual(try AsyCipher.decrypt(cipherString: cipher, privkey: carolPriv), key)
    }

    /// **Membership is checked against what this device already knows**,
    /// never against what the request says. Otherwise asking politely
    /// would be enough to be let in.
    func testANonMemberAskingForAKeyGetsNothing() throws {
        try bobsRoom()
        _ = try session.symkeys.store(
            Data(repeating: 0x5A, count: 32), for: roomId, version: 1
        )
        let outcome = try router().route(request(for: roomId, from: mallory), as: me, now: at(10))
        XCTAssertTrue(outcome.outbound.isEmpty)
    }

    /// A room is not on the chain, so a refusal there has nothing to be
    /// rechecked against.
    func testARoomRefusalAsksForNoRecheck() throws {
        try bobsRoom()
        _ = try session.symkeys.store(
            Data(repeating: 0x5A, count: 32), for: roomId, version: 1
        )
        let outcome = try router().route(request(for: roomId, from: mallory), as: me, now: at(10))
        XCTAssertNil(outcome.recheckMembership)
    }

    /// **A team refusal is made on this device's copy of the team**, which
    /// only the team sync refreshes. So it names the team for a recheck,
    /// and once the copy lists the asker the same request is answered.
    func testATeamRefusalOnAStaleRosterIsAnsweredOnceTheRosterCatchesUp() throws {
        let teamId = "team_5e1d02d4"
        try session.teams.upsert(Team(owner: bob, members: [bob, me], active: true, id: teamId))
        _ = try session.symkeys.store(Data(repeating: 0x6B, count: 32), for: teamId, version: 7)
        let asked = request(for: teamId, from: carol)

        let refused = try router().route(asked, as: me, now: at(10))
        XCTAssertTrue(refused.outbound.isEmpty)
        XCTAssertEqual(refused.recheckMembership, teamId)

        // What the team sync would store once the chain lists Carol.
        try session.teams.upsert(Team(owner: bob, members: [bob, me, carol], active: true, id: teamId))
        let answered = try router().route(asked, as: me, now: at(11))
        XCTAssertEqual(answered.outbound.first?.targetId, carol)
        XCTAssertNil(answered.recheckMembership)
    }

    /// Being asked for something we do not have is silence, not an
    /// error: two members answering the same request is the normal case.
    func testBeingAskedForAKeyWeDoNotHoldAnswersNothing() throws {
        try bobsRoom()
        let outcome = try router().route(request(for: roomId, from: carol), as: me, now: at(10))
        XCTAssertTrue(outcome.outbound.isEmpty)
    }

    private func request(
        for entityId: String, version: Int64?, from sender: String
    ) -> ImMessage {
        var m = KeyExchange.request(
            entityId: entityId, versions: version.map { [$0] } ?? [], from: sender, to: me, now: t0
        )
        m.id = ImMessage.hexId(fudpId: 9_101)
        m.requestId = m.id  // as namedAsking() builds it
        return m
    }

    /// **A named version is answered with that version**, not with
    /// whatever is current.
    ///
    /// This is the regression: both clients parsed the version out of
    /// the request and then answered with `currentVersion`, so a member
    /// who held v2..v6 and needed v1 was handed v6 — a key they already
    /// had — however often they asked. FIMP4V3 §5.1 defines the form and
    /// §7.4 says recovery asks for the *missing* version.
    func testAnOldVersionCanBeAskedForByName() throws {
        try bobsRoom()
        let v1 = Data(repeating: 0x11, count: 32)
        let v6 = Data(repeating: 0x66, count: 32)
        _ = try session.symkeys.store(v1, for: roomId, version: 1)
        _ = try session.symkeys.store(v6, for: roomId, version: 6)
        XCTAssertEqual(try session.symkeys.currentVersion(for: roomId), 6)

        let outcome = try router().route(
            request(for: roomId, version: 1, from: carol), as: me, now: at(10)
        )
        let reply = try XCTUnwrap(outcome.outbound.first)
        XCTAssertEqual(reply.symkeyVersion, 1, "the version asked for, not the current one")

        let (_, cipher) = try XCTUnwrap(SymkeyShare.parse(try XCTUnwrap(reply.content)))
        XCTAssertEqual(try AsyCipher.decrypt(cipherString: cipher, privkey: carolPriv), v1)
    }

    /// Naming no version still means "whatever you have now" — the form
    /// a new joiner sends, and the one every older client sends.
    func testANamelessRequestStillGetsTheCurrentVersion() throws {
        try bobsRoom()
        _ = try session.symkeys.store(
            Data(repeating: 0x11, count: 32), for: roomId, version: 1
        )
        let v6 = Data(repeating: 0x66, count: 32)
        _ = try session.symkeys.store(v6, for: roomId, version: 6)

        let outcome = try router().route(request(for: roomId, from: carol), as: me, now: at(10))
        XCTAssertEqual(try XCTUnwrap(outcome.outbound.first).symkeyVersion, 6)
    }

    // MARK: - SYMKEY_HISTORY

    /// The deprecated `SYMKEY_HISTORY` form, built by hand: we never send
    /// it any more (§5.2), but must still answer it as an alias.
    private func historyRequest(
        for entityId: String, versions: [Int64], from sender: String
    ) throws -> ImMessage {
        var m = ImMessage.request(
            type: .p2p, from: sender, to: me, requestType: .symkeyHistory,
            data: SymkeyShare.request(entityId: entityId, versions: versions), now: t0
        )
        m.id = ImMessage.hexId(fudpId: 9_200)
        return m
    }

    /// A batch is answered with one `SYMKEY` per version held, all
    /// carrying the request's id — FIMP4V3 §5.2.
    func testABatchIsAnsweredOncePerVersionHeld() throws {
        try bobsRoom()
        let keys: [Int64: Data] = [
            1: Data(repeating: 0x11, count: 32),
            2: Data(repeating: 0x22, count: 32),
            3: Data(repeating: 0x33, count: 32),
        ]
        for (version, key) in keys {
            _ = try session.symkeys.store(key, for: roomId, version: version)
        }

        let ask = try historyRequest(for: roomId, versions: [1, 2, 3], from: carol)
        let outcome = try router().route(ask, as: me, now: at(10))

        XCTAssertEqual(outcome.outbound.count, 3)
        XCTAssertEqual(outcome.outbound.compactMap(\.symkeyVersion).sorted(), [1, 2, 3])
        for reply in outcome.outbound {
            XCTAssertEqual(reply.contentType, .symkey)
            XCTAssertEqual(reply.targetId, carol)
            XCTAssertEqual(
                reply.requestId, ask.id,
                "every share in a batch carries the request's id, or the receiver drops all but the first"
            )
            let version = try XCTUnwrap(reply.symkeyVersion)
            let (_, cipher) = try XCTUnwrap(SymkeyShare.parse(try XCTUnwrap(reply.content)))
            XCTAssertEqual(try AsyCipher.decrypt(cipherString: cipher, privkey: carolPriv), keys[version])
        }
    }

    /// Versions we do not hold are **absent from the answer**, not a
    /// reason to refuse it: five of eight is five keys they needed.
    func testABatchAnswersWhatItCanAndSkipsTheRest() throws {
        try bobsRoom()
        _ = try session.symkeys.store(
            Data(repeating: 0x22, count: 32), for: roomId, version: 2
        )

        let outcome = try router().route(
            try historyRequest(for: roomId, versions: [1, 2, 3], from: carol), as: me, now: at(10)
        )
        XCTAssertEqual(outcome.outbound.compactMap(\.symkeyVersion), [2])
    }

    /// Holding none of them is silence, like any other unanswerable ask.
    func testABatchWeCanAnswerNoneOfIsSilent() throws {
        try bobsRoom()
        let outcome = try router().route(
            try historyRequest(for: roomId, versions: [1, 2], from: carol), as: me, now: at(10)
        )
        XCTAssertTrue(outcome.outbound.isEmpty)
        XCTAssertFalse(outcome.acted)
    }

    /// The membership check is the same one, made once for the batch —
    /// a non-member gets nothing, however many versions they name.
    func testANonMemberGetsNoBatch() throws {
        try bobsRoom()
        for version in Int64(1) ... 3 {
            _ = try session.symkeys.store(
                Data(repeating: 0x44, count: 32), for: roomId, version: version
            )
        }
        let outcome = try router().route(
            try historyRequest(for: roomId, versions: [1, 2, 3], from: mallory), as: me, now: at(10)
        )
        XCTAssertTrue(outcome.outbound.isEmpty)
    }

    /// A single-version answer echoes the request id too — §5.1 says so,
    /// and Android discards a non-owner's share that matches no nonce it
    /// is holding, so an answer without it was silently thrown away.
    func testASingleAnswerEchoesTheRequestId() throws {
        try bobsRoom()
        _ = try session.symkeys.store(
            Data(repeating: 0x5A, count: 32), for: roomId, version: 1
        )
        let ask = request(for: roomId, from: carol)
        let outcome = try router().route(ask, as: me, now: at(10))
        XCTAssertEqual(try XCTUnwrap(outcome.outbound.first).requestId, ask.id)
    }

    /// The request as Android sends it: a FUDP `id` assigned by the
    /// transport, and the nonce it recorded its ask under in
    /// `requestId`. The answer must carry the nonce — echoing the `id`
    /// is what left a team key requested from Android unanswered, since
    /// Android drops a non-owner's share that matches no nonce it holds.
    func testAnAndroidRequestIsAnsweredWithItsNonce() throws {
        try bobsRoom()  // Bob owns it, so our answer is a non-owner's.
        _ = try session.symkeys.store(
            Data(repeating: 0x5B, count: 32), for: roomId, version: 1_792_907_077
        )
        var ask = ImMessage.request(
            type: .p2p, from: carol, to: me, requestType: .symkey,
            data: "\(roomId):1792907077", now: t0
        )
        ask.id = "8795057db4d90022"
        ask.requestId = "bf2a44808dfd438d"

        let outcome = try router().route(ask, as: me, now: at(10))
        let reply = try XCTUnwrap(outcome.outbound.first)
        XCTAssertEqual(reply.symkeyVersion, 1_792_907_077)
        XCTAssertEqual(reply.requestId, "bf2a44808dfd438d")
    }

    /// A request that carries no `requestId` — the spec's shape — is
    /// still answered with its `id`.
    func testARequestWithoutARequestIdIsAnsweredWithItsId() throws {
        try bobsRoom()
        _ = try session.symkeys.store(
            Data(repeating: 0x5C, count: 32), for: roomId, version: 1
        )
        var ask = request(for: roomId, from: carol)
        ask.requestId = nil
        let outcome = try router().route(ask, as: me, now: at(10))
        XCTAssertEqual(try XCTUnwrap(outcome.outbound.first).requestId, ask.id)
    }

    /// Our own requests carry their id in `requestId` as well, so a
    /// responder that echoes either field answers with the id we record.
    func testOurRequestsCarryTheirIdAsRequestId() throws {
        let single = KeyExchange.request(entityId: roomId, versions: [3], from: me, to: bob, now: t0)
        let batch = KeyExchange.request(entityId: roomId, versions: [1, 2], from: me, to: bob, now: t0)
        XCTAssertEqual(batch.requestType, .symkey, "a list rides a plain SYMKEY; SYMKEY_HISTORY is never sent")
        XCTAssertEqual(batch.content, "\(roomId):1,2")
        let info = KeyExchange.roomInfoRequest(roomId: roomId, from: me, to: bob, now: t0)
        for m in [single, batch, info] {
            XCTAssertNotNil(m.id)
            XCTAssertEqual(m.requestId, m.id)
        }
    }

    /// FIMP4V3 §5.1: a plain `SYMKEY` request may name several versions,
    /// and is answered per version — not read as "no version" and
    /// answered with the current key.
    func testASymkeyRequestNamingAListIsAnsweredPerVersion() throws {
        try bobsRoom()
        for version in Int64(1) ... 3 {
            _ = try session.symkeys.store(
                Data(repeating: UInt8(0x70 + version), count: 32), for: roomId, version: version
            )
        }
        var ask = ImMessage.request(
            type: .p2p, from: carol, to: me, requestType: .symkey,
            data: "\(roomId):1,2", now: t0
        )
        ask.id = ImMessage.hexId(fudpId: 9_400)
        ask.requestId = "0123456789abcdef"

        let outcome = try router().route(ask, as: me, now: at(10))
        XCTAssertEqual(outcome.outbound.compactMap(\.symkeyVersion).sorted(), [1, 2])
        XCTAssertTrue(outcome.outbound.allSatisfy { $0.requestId == "0123456789abcdef" })
    }

    /// A non-owner's `ROOM_INFO` answer says which request it answers,
    /// or Android refuses it as unsolicited.
    func testARoomInfoAnswerCarriesTheRequestId() throws {
        try bobsRoom()
        var ask = roomInfoRequest(for: roomId, from: carol)
        ask.requestId = "fedcba9876543210"
        let outcome = try router().route(ask, as: me, now: at(10))
        XCTAssertEqual(try XCTUnwrap(outcome.outbound.first).requestId, "fedcba9876543210")
    }

    /// Asked for a version we do not hold, we say nothing — rather than
    /// substituting the one we do have.
    ///
    /// Substituting is worse than silence: it looks like a successful
    /// exchange, the asker stores a key they almost certainly already
    /// had, and the messages they cannot read stay unreadable with
    /// nothing to show why. Silence leaves the request outstanding for a
    /// member who does hold it.
    func testAskingForAVersionWeLackIsNotAnsweredWithAnother() throws {
        try bobsRoom()
        _ = try session.symkeys.store(
            Data(repeating: 0x66, count: 32), for: roomId, version: 6
        )

        let outcome = try router().route(
            request(for: roomId, version: 1, from: carol), as: me, now: at(10)
        )
        XCTAssertTrue(outcome.outbound.isEmpty, "no answer beats the wrong answer")
        XCTAssertFalse(outcome.acted)
    }

    // MARK: - room info requests

    private func roomInfoRequest(for roomId: String, from sender: String) -> ImMessage {
        var m = KeyExchange.roomInfoRequest(roomId: roomId, from: sender, to: me, now: t0)
        m.id = ImMessage.hexId(fudpId: 9_150)
        m.requestId = m.id  // as namedAsking() builds it
        return m
    }

    /// Somebody in the room asks what it looks like, and the answer is a
    /// `ROOM_INFO` — the same envelope an invitation uses, so it carries
    /// the membership and the key together.
    func testAMemberAskingForRoomDetailsGetsThem() throws {
        try bobsRoom()
        _ = try session.symkeys.store(
            Data(repeating: 0x3C, count: 32), for: roomId, version: 2
        )

        let outcome = try router().route(roomInfoRequest(for: roomId, from: carol), as: me, now: at(10))
        let reply = try XCTUnwrap(outcome.outbound.first)
        XCTAssertEqual(reply.contentType, .roomInfo)
        XCTAssertEqual(reply.targetId, carol)
        // P2P, because the asker may be someone who cannot read the
        // room's own channel — which is usually exactly why they asked.
        XCTAssertEqual(reply.type, .p2p)

        let info = try RoomInfo.fromJson(try XCTUnwrap(reply.content))
        XCTAssertEqual(info.id, roomId)
        XCTAssertEqual(info.symkeyVersion, 2)
        XCTAssertNotNil(info.symkey, "the key travels with the details")
    }

    /// **Any member may answer, and that is not a hole**: the receiving
    /// side strips `members` and `owner` from a non-owner's `ROOM_INFO`
    /// and keeps only the name and the key. This test pins that we are
    /// willing to answer as a plain member, since that answer delivers
    /// the part that was usually missing.
    func testANonOwnerStillAnswersARoomInfoRequest() throws {
        try bobsRoom()  // Bob owns it; we are only a member.
        let outcome = try router().route(roomInfoRequest(for: roomId, from: carol), as: me, now: at(10))
        XCTAssertEqual(outcome.outbound.count, 1)
    }

    func testARoomInfoRequestFromANonMemberIsRefused() throws {
        try bobsRoom()
        let outcome = try router().route(
            roomInfoRequest(for: roomId, from: mallory), as: me, now: at(10)
        )
        XCTAssertTrue(outcome.outbound.isEmpty)
    }

    func testARoomInfoRequestForARoomWeDoNotHaveAnswersNothing() throws {
        let outcome = try router().route(
            roomInfoRequest(for: "room_unknown0000000000", from: carol), as: me, now: at(10)
        )
        XCTAssertTrue(outcome.outbound.isEmpty)
    }

    // MARK: - asking our own other devices

    /// A request from our own FID is a request from **our other device**
    /// — one signed in as this identity without the key — and it is
    /// answered exactly like a member's: both parties are members, we
    /// hold the key, so a share goes back, sealed to our own pubkey.
    ///
    /// This is the re-installed owner's only way back in, so the room
    /// here is one **we** own: nobody else holds its key.
    func testARequestFromOurOwnFidIsAnswered() throws {
        try session.rooms.upsert(
            Room(owner: me, name: "Mine", members: [me, carol], id: roomId)
        )
        let key = Data(repeating: 0x6B, count: 32)
        _ = try session.symkeys.store(key, for: roomId, version: 2)

        let outcome = try router().route(request(for: roomId, from: me), as: me, now: at(10))
        let reply = try XCTUnwrap(outcome.outbound.first)
        XCTAssertEqual(reply.contentType, .symkey)
        XCTAssertEqual(reply.senderId, me)
        XCTAssertEqual(reply.targetId, me, "back to our own FID, where the other device collects")
        XCTAssertEqual(reply.type, .p2p)
        XCTAssertEqual(reply.symkeyVersion, 2)

        let (entityId, cipher) = try XCTUnwrap(SymkeyShare.parse(try XCTUnwrap(reply.content)))
        XCTAssertEqual(entityId, roomId)
        XCTAssertEqual(try AsyCipher.decrypt(cipherString: cipher, privkey: alicePriv), key)
    }

    /// The same for room details: our other device asking about a room
    /// we are in gets the `ROOM_INFO`, key included.
    func testARoomInfoRequestFromOurOwnFidIsAnswered() throws {
        try bobsRoom()
        _ = try session.symkeys.store(
            Data(repeating: 0x3C, count: 32), for: roomId, version: 4
        )
        let outcome = try router().route(roomInfoRequest(for: roomId, from: me), as: me, now: at(10))
        let reply = try XCTUnwrap(outcome.outbound.first)
        XCTAssertEqual(reply.contentType, .roomInfo)
        XCTAssertEqual(reply.targetId, me)
        let info = try RoomInfo.fromJson(try XCTUnwrap(reply.content))
        XCTAssertEqual(info.symkeyVersion, 4)
        XCTAssertNotNil(info.symkey)
    }

    /// The device that *sent* the request collects its own copy too, and
    /// holds no key — that is why it asked. It must stay silent rather
    /// than answer itself with nothing, or loop.
    func testOurOwnRequestReadBackWithoutTheKeyAnswersNothing() throws {
        try session.rooms.upsert(
            Room(owner: me, name: "Mine", members: [me, carol], id: roomId)
        )
        let outcome = try router().route(request(for: roomId, from: me), as: me, now: at(10))
        XCTAssertTrue(outcome.outbound.isEmpty)
    }

    /// **Not a trust rule.** A share whose sender FID is ours is not
    /// thereby from the owner: a FID in a message is written by whoever
    /// sent it. In a room Bob owns, "from us" must not replace a version
    /// we already hold — the acceptance side is exactly as strict as it
    /// was before self-requests existed.
    func testAShareClaimingToBeFromUsCannotOverwriteInSomeoneElsesRoom() throws {
        try bobsRoom()
        let original = Data(repeating: 0x11, count: 32)
        _ = try session.symkeys.store(original, for: roomId, version: 1)

        _ = try router().route(
            try share(Data(repeating: 0xEE, count: 32), version: 1, for: roomId, from: me),
            as: me, now: at(10)
        )
        XCTAssertEqual(try session.symkeys.keys(for: roomId, version: 1).first, original)
    }

    // MARK: - asking several people at once

    /// Asking is addressed to exactly the people chosen — **our own FID
    /// included**. It used to be dropped, on the theory that asking
    /// ourselves is a no-op; it is how a second device signed in as this
    /// identity reaches the first one, which holds the key.
    func testRequestsAreBuiltForEveryoneChosenIncludingUs() {
        let asks = KeyExchange.requests(
            entityId: roomId, kind: .symkey, from: me, to: [bob, carol, me], now: t0
        )
        XCTAssertEqual(asks.compactMap(\.targetId), [bob, carol, me])
        XCTAssertTrue(asks.allSatisfy { $0.requestType == .symkey && $0.type == .p2p })
        XCTAssertTrue(asks.allSatisfy { $0.senderId == me })
        XCTAssertTrue(asks.allSatisfy { $0.id != nil }, "queueable")
    }

    /// A request to ourselves alone — the re-installed owner's case — is
    /// emitted, for both kinds.
    func testARequestToOnlyOurselvesIsEmitted() {
        for kind in [RequestType.symkey, .roomInfo] {
            let asks = KeyExchange.requests(entityId: roomId, kind: kind, from: me, to: [me], now: t0)
            XCTAssertEqual(asks.count, 1, "\(kind)")
            XCTAssertEqual(asks.first?.targetId, me)
            XCTAssertEqual(asks.first?.requestType, kind)
            XCTAssertEqual(asks.first?.content, roomId)
        }
    }

    /// The same FID twice is one question, not two paid-for puts.
    func testRequestsDropDuplicates() {
        let asks = KeyExchange.requests(
            entityId: roomId, kind: .symkey, from: me, to: [me, bob, me, bob], now: t0
        )
        XCTAssertEqual(asks.compactMap(\.targetId), [me, bob])
    }

    func testRoomInfoRequestsCarryTheirOwnRequestType() {
        let asks = KeyExchange.requests(
            entityId: roomId, kind: .roomInfo, from: me, to: [bob], now: t0
        )
        XCTAssertEqual(asks.first?.requestType, .roomInfo)
        XCTAssertEqual(asks.first?.content, roomId)
    }

    // MARK: - room notifications

    /// An invitation to a room we do not have is **stored, not applied**
    /// — and storing it is the point: a collect that runs in the
    /// background is exactly when one arrives, and a dialog nobody saw
    /// would have lost it.
    func testAnInvitationIsKeptForAPersonToAnswer() throws {
        var info = RoomInfo(name: "Somewhere new", owner: bob, members: [bob, me])
        info.id = roomId
        var message = ImMessage.roomNotice(
            .roomInfo, from: bob, to: me, content: info.wireJson(), now: t0
        )
        message.type = .p2p
        message.id = ImMessage.hexId(fudpId: 9_200)

        let outcome = try router().route(message, as: me, now: at(10))
        XCTAssertEqual(outcome.invitation?.from, bob)

        let stored = try XCTUnwrap(try session.roomInvites.get(roomId: roomId))
        XCTAssertEqual(stored.from, bob)
        XCTAssertEqual(stored.name, "Somewhere new")
        // Not joined: the room itself is still not in the store.
        XCTAssertNil(try session.rooms.get(id: roomId))
    }

    /// The owner announces a new membership, and the row the chat list
    /// draws follows it. Nothing else would ever bring the two back
    /// together: a room has no chain to sync from, so a member added on
    /// the owner's device and applied here would otherwise leave this
    /// header counting the room as it was.
    func testAnOwnersUpdateReachesTheConversationRow() throws {
        try bobsRoom()
        try session.roomConversations.sync(roomId)
        XCTAssertEqual(
            try session.conversations.get(type: .room, targetId: roomId)?.memberNum, 3
        )

        var info = RoomInfo(name: "Bob's other place", owner: bob, members: [bob, me, carol, mallory])
        info.id = roomId
        var message = ImMessage.roomNotice(
            .roomInfo, from: bob, to: me, content: info.wireJson(), now: t0
        )
        message.type = .p2p
        message.id = ImMessage.hexId(fudpId: 9_250)

        _ = try router().route(message, as: me, now: at(10))
        let row = try XCTUnwrap(try session.conversations.get(type: .room, targetId: roomId))
        XCTAssertEqual(row.memberNum, 4)
        XCTAssertEqual(row.displayName, "Bob's other place")
    }

    /// A `ROOM_INFO` carrying a key sealed to us, as `sender` builds it.
    private func roomInfo(
        from sender: String, claimingOwner owner: String, name: String,
        key: Data, version: Int64, answering requestId: String? = nil
    ) throws -> ImMessage {
        var info = RoomInfo(name: name, owner: owner, members: [owner, me])
        info.id = roomId
        info.symkey = try AsyOneWayCipher.encrypt(plaintext: key, toPubkey: try pubkey(alicePriv))
        info.symkeyVersion = version
        var message = ImMessage.roomNotice(.roomInfo, from: sender, to: me, content: info.wireJson(), now: t0)
        message.type = .p2p
        message.id = ImMessage.hexId(fudpId: 9_260)
        message.requestId = requestId
        return message
    }

    /// FIMP2V3 §4.4 / §8.6: a member who was not asked cannot push a key
    /// through `ROOM_INFO` either — and naming themselves `owner` inside
    /// the message changes nothing, because the owner is the one on our
    /// record.
    func testAnUnaskedMembersRoomInfoIsDroppedWhoeverItClaimsOwnsTheRoom() throws {
        try bobsRoom()
        let outcome = try router().route(
            try roomInfo(from: carol, claimingOwner: carol, name: "Carol's now",
                         key: Data(repeating: 0x7A, count: 32), version: 9),
            as: me, now: at(10)
        )
        XCTAssertNil(outcome.learnedKeyFor)
        XCTAssertFalse(try session.symkeys.has(entityId: roomId, version: 9))
        let room = try XCTUnwrap(try session.rooms.get(id: roomId))
        XCTAssertEqual(room.owner, bob)
        XCTAssertEqual(room.name, "Bob's place")
        XCTAssertEqual(room.members, [bob, me, carol])
    }

    /// Asked, a member's `ROOM_INFO` gives us the key — and only the key:
    /// name, `home`, owner and members are the owner's to change.
    func testAnAskedMembersRoomInfoDeliversOnlyTheKey() throws {
        try bobsRoom()
        let asked = try session.keyAsks.ask(
            entityId: roomId, kind: .roomInfo, of: [carol], from: me, now: t0
        )
        let requestId = try XCTUnwrap(asked.outbound.first?.id)

        let outcome = try router().route(
            try roomInfo(from: carol, claimingOwner: carol, name: "Carol's now",
                         key: Data(repeating: 0x7B, count: 32), version: 9, answering: requestId),
            as: me, now: at(10)
        )
        XCTAssertEqual(outcome.learnedKeyFor, roomId)
        XCTAssertTrue(try session.symkeys.has(entityId: roomId, version: 9))
        let room = try XCTUnwrap(try session.rooms.get(id: roomId))
        XCTAssertEqual(room.owner, bob)
        XCTAssertEqual(room.name, "Bob's place")
        XCTAssertEqual(room.members, [bob, me, carol])
    }

    /// A room closed here answers nothing (FIMP2V3 §3.7, §5.1).
    func testAClosedRoomAnswersNoRequest() throws {
        try session.rooms.upsert(
            Room(owner: bob, name: "Bob's place", members: [bob, me, carol], active: false, id: roomId)
        )
        _ = try session.symkeys.store(Data(repeating: 0x5D, count: 32), for: roomId, version: 1)
        XCTAssertTrue(try router().route(request(for: roomId, from: carol), as: me, now: at(10)).outbound.isEmpty)
        XCTAssertTrue(try router().route(roomInfoRequest(for: roomId, from: carol), as: me, now: at(10)).outbound.isEmpty)
    }

    /// Anything else is left alone rather than guessed at.
    func testAnUnrelatedSignalDoesNothing() throws {
        var m = ImMessage.make(type: .p2p, from: bob, to: me, contentType: .typing, now: t0)
        m.id = ImMessage.hexId(fudpId: 9_300)
        XCTAssertEqual(try router().route(m, as: me, now: at(10)), .nothing)
    }
}
