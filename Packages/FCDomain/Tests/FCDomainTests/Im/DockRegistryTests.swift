import XCTest
import FCCore
import FCTransport
import FCStorage
@testable import FCDomain

/// Delivery across **more than one** DOCK server — the shape the network
/// actually has, and the one a single connection cannot serve.
///
/// Every party declares its own DOCK in its `home`: a FID's in
/// `freer.home`, a square's in `square.home`. So a message to a square
/// belongs on the square's server, a message to a person belongs on
/// theirs, and neither is ours. These tests run three servers at once
/// and assert the traffic lands on the right one.
final class DockRegistryTests: XCTestCase {

    private var baseDir: URL!
    private var manager: ConfigureManager!
    private var network: DockNetwork!

    private let alicePriv = Data(repeating: 0xA1, count: 32)
    private let bobPriv = Data(repeating: 0xB2, count: 32)

    /// Own-DOCK addresses as Settings holds them — bare `host:port`.
    private let aliceDock = "dock.alice:8500"
    private let bobDock = "dock.bob:8500"
    /// The same servers as a `home` map spells them. A home value is a
    /// SID or a scheme-qualified URL and never a bare host:port, so
    /// these deliberately differ from the two above: reconciling the two
    /// spellings is exactly what ``FudpUrl`` is for.
    private let aliceDockHome = "fudp://dock.alice:8500"
    private let bobDockHome = "fudp://dock.bob:8500"
    private let squareDock = "https://dock.square"

    private let squareId = "8e7d6c5b" + String(repeating: "0", count: 56)

    private let t0 = Date(timeIntervalSince1970: 1_755_100_000)
    private func at(_ seconds: TimeInterval) -> Date { t0.addingTimeInterval(seconds) }

    override func setUpWithError() throws {
        baseDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("DockRegistryTests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: baseDir, withIntermediateDirectories: true)
        manager = try ConfigureManager(baseDirectory: baseDir)
        network = DockNetwork()
    }

    override func tearDownWithError() throws {
        network = nil
        manager = nil
        if let baseDir { try? FileManager.default.removeItem(at: baseDir) }
    }

    /// A session whose own DOCK is `ownDock`, wired to the shared
    /// network so it can reach the others by URL.
    private func makeSession(
        privkey: Data, label: String, ownDock: String
    ) async throws -> ActiveSession {
        let configure = try manager.createConfigure(
            password: Data("\(label)-pwd".utf8), kdfKind: .legacySha256
        )
        let info = try configure.addMain(privkey: privkey, label: label)
        let session = try configure.unlockMain(fid: info.fid, fapi: network.server(at: ownDock))
        let network = self.network!
        await session.dockRegistry.configure(
            ownDockUrl: ownDock,
            ownClient: network.server(at: ownDock),
            connect: { url in try network.connect(to: url) }
        )
        try acceptTheCast(session)
        return session
    }

    /// Consent, stated once for the whole cast.
    ///
    /// These suites are about moving messages, and they all assume the
    /// two ends are already talking. Since the stranger gate landed that
    /// assumption has to be made explicit: an unaccepted FID's first P2P
    /// message is **held**, not filed. That rule is tested where it
    /// belongs, in `ContactPolicyTests`.
    private func acceptTheCast(_ session: ActiveSession) throws {
        for privkey in [alicePriv, bobPriv] {
            let fid = try FchAddress(publicKey: Secp256k1.publicKey(fromPrivateKey: privkey)).fid
            try session.contactPolicy.mutate(liveFid: session.liveFid) { $0.allow(fid) }
        }
    }

    private func pubkey(_ privkey: Data) throws -> Data {
        try Secp256k1.publicKey(fromPrivateKey: privkey)
    }

    // MARK: - startup

    /// A relaunch rebuilds the map from addresses it remembered, with no
    /// lookup in the way of the first collect; only a SID never seen
    /// before costs one, shared by every group that names it.
    func testAddressesAreLookedUpOnceAndRememberedAcrossLaunches() async throws {
        let sid = String(repeating: "ab", count: 32)
        network.serviceById[sid] = ["id": sid, "home": ["API": "https://dock.square"]]
        let otherSquare = "7f6e5d4c" + String(repeating: "0", count: 56)
        let bob = try await makeSession(privkey: bobPriv, label: "bob", ownDock: bobDock)
        for id in [squareId, otherSquare] {
            try bob.squares.upsert(Square(
                name: "Square", members: [bob.liveFid],
                home: [ServiceName.dock: "(sid)\(sid)"], id: id
            ))
        }

        await bob.refreshDockRegistry()
        XCTAssertEqual(network.serviceLookups, 1, "both squares resolved in one round trip")
        let url1 = await bob.dockRegistry.entry(type: .square, id: squareId)?.dockUrl
        XCTAssertEqual(url1, "fudp://dock.square:8500")

        // A fresh resolver, as after a relaunch: nothing cached in memory.
        await bob.homeServices.clearCache()
        await bob.refreshDockRegistry()
        XCTAssertEqual(network.serviceLookups, 1, "remembered, not looked up again")
        let url2 = await bob.dockRegistry.entry(type: .square, id: otherSquare)?.dockUrl
        XCTAssertEqual(url2, "fudp://dock.square:8500")
    }

    /// A remembered address is checked once collecting is under way, and
    /// a group whose service has moved follows it.
    func testRecheckFollowsAServiceThatMoved() async throws {
        let sid = String(repeating: "cd", count: 32)
        network.serviceById[sid] = ["id": sid, "home": ["API": "https://dock.square"]]
        let bob = try await makeSession(privkey: bobPriv, label: "bob", ownDock: bobDock)
        try bob.squares.upsert(Square(
            name: "Square", members: [bob.liveFid],
            home: [ServiceName.dock: "(sid)\(sid)"], id: squareId
        ))
        await bob.refreshDockRegistry()
        let unchanged = await bob.dockRegistry.recheckAddresses()
        XCTAssertFalse(unchanged)

        network.serviceById[sid] = ["id": sid, "home": ["API": "https://dock.moved"]]
        let moved = await bob.dockRegistry.recheckAddresses()
        XCTAssertTrue(moved)
        let url3 = await bob.dockRegistry.entry(type: .square, id: squareId)?.dockUrl
        XCTAssertEqual(url3, "fudp://dock.moved:8500")
    }

    /// Our own DOCK is collected first, whatever its name sorts as.
    func testOwnDockIsTheFirstTarget() async throws {
        let bob = try await makeSession(privkey: bobPriv, label: "bob", ownDock: "zz.bob:8500")
        try bob.squares.upsert(Square(
            name: "Square", members: [bob.liveFid],
            home: [ServiceName.dock: squareDock], id: squareId
        ))
        await bob.refreshDockRegistry()
        let targets = await bob.dockRegistry.fetchTargets()
        XCTAssertEqual(targets.map(\.dockUrl), ["fudp://zz.bob:8500", "fudp://dock.square:8500"])
    }

    /// The home tiles: waiting until a DOCK's first collect ends, then
    /// its result, and a group tile only partly failed when one of its
    /// DOCKs refuses and another answers.
    func testTileHealthFollowsEachDocksLastCollect() async throws {
        let bob = try await makeSession(privkey: bobPriv, label: "bob", ownDock: bobDock)
        let otherSquare = "7f6e5d4c" + String(repeating: "0", count: 56)
        try bob.squares.upsert(Square(name: "A", members: [bob.liveFid], home: [ServiceName.dock: squareDock], id: squareId))
        try bob.squares.upsert(Square(name: "B", members: [bob.liveFid], home: [ServiceName.dock: "https://dock.other"], id: otherSquare))
        network.refuseConnections.insert("fudp://dock.other:8500")
        await bob.refreshDockRegistry()
        let registry = bob.dockRegistry

        let before = await registry.health(for: .square)
        XCTAssertEqual(before, .loading)
        let noRooms = await registry.health(for: .room)
        XCTAssertNil(noRooms, "no DOCK behind the tile, nothing to show")

        _ = try await bob.courier.collect(as: bob.liveFid, privkey: bobPriv, now: at(60))
        let own = await registry.health(for: .p2p)
        XCTAssertEqual(own, .ok)
        let squares = await registry.health(for: .square)
        XCTAssertEqual(squares, .partial)
        let failing = await registry.failingDocks(for: .square)
        XCTAssertEqual(failing, ["fudp://dock.other:8500"])

        await registry.markRetrying(failing)
        let retrying = await registry.health(for: .square)
        XCTAssertEqual(retrying, .loading)
    }

    // MARK: - an inbox away from BASE

    /// `home.DOCK` is where everybody puts our messages, and it need not be
    /// the server the chain is read through.
    func testOurMessagesAreReadAtTheDockOurHomeNames() async throws {
        let homeDock = "fudp://dock.home:8500"
        let alice = try await makeSession(privkey: alicePriv, label: "alice", ownDock: aliceDock)
        let bob = try await makeSession(privkey: bobPriv, label: "bob", ownDock: bobDock)
        network.homeByFid[bob.liveFid] = [ServiceName.dock: homeDock]
        try bob.squares.upsert(Square(
            name: "Square", members: [bob.liveFid], home: [ServiceName.dock: homeDock], id: squareId
        ))
        // Before our home is known: BASE for us, and the square's DOCK is
        // walked without us, past what waits there for us.
        await bob.refreshDockRegistry()
        try await sendP2P(from: alice, to: bob, "waiting")
        XCTAssertEqual(network.items(at: homeDock).count, 1)
        await bob.dockRegistry.setCursor(["900", "dock-900"], for: homeDock)
        _ = try await bob.courier.collect(as: bob.liveFid, privkey: bobPriv, now: at(60))
        let thread = Conversation.id(type: .p2p, targetId: alice.liveFid)
        XCTAssertEqual(try bob.chat.page(thread).messages.count, 0)

        _ = try await bob.refreshLiveFidInfo()
        let moved = await bob.followHomeDock()
        XCTAssertTrue(moved)
        let again = await bob.followHomeDock()
        XCTAssertFalse(again, "nothing new")
        let inbox = await bob.dockRegistry.inboxDockUrl
        XCTAssertEqual(inbox, homeDock)
        let first = await bob.dockRegistry.fetchTargets().first
        XCTAssertEqual(first?.dockUrl, homeDock)
        XCTAssertEqual(first?.recipientIds.sorted(), [bob.liveFid, squareId].sorted())

        _ = try await bob.courier.collect(as: bob.liveFid, privkey: bobPriv, now: at(120))
        XCTAssertEqual(try bob.chat.page(thread).messages.map(\.content), ["waiting"])
        let cursor = await bob.dockRegistry.cursor(for: homeDock)
        XCTAssertEqual(cursor, ["900", "dock-900"], "catching up does not move it back")
        let new = await bob.dockRegistry.newRecipients(at: homeDock, among: [bob.liveFid, squareId])
        XCTAssertEqual(new, [], "and is done once")
    }

    /// A group joined later on a DOCK already read is caught up too, while
    /// what was read there before is not read again.
    func testOnlyTheNewRecipientIsCaughtUp() async throws {
        let bob = try await makeSession(privkey: bobPriv, label: "bob", ownDock: bobDock)
        await bob.refreshDockRegistry()
        let registry = bob.dockRegistry
        let none = await registry.newRecipients(at: bobDock, among: [bob.liveFid])
        XCTAssertEqual(none, [], "no cursor yet: the first walk starts at the start")
        await registry.setCursor(["5", "dock-5"], for: bobDock)
        let before = await registry.newRecipients(at: bobDock, among: [bob.liveFid, squareId])
        XCTAssertEqual(before, [], "a cursor from before this was tracked had moved for all of them at BASE")
        await registry.markCollected([bob.liveFid], at: bobDock)
        let joined = await registry.newRecipients(at: bobDock, among: [bob.liveFid, squareId])
        XCTAssertEqual(joined, [squareId])
    }

    /// A home DOCK that cannot be found leaves BASE, rather than nothing.
    func testAnUnknownHomeDockFallsBackToBase() async throws {
        let bob = try await makeSession(privkey: bobPriv, label: "bob", ownDock: bobDock)
        network.homeByFid[bob.liveFid] = [ServiceName.dock: "(sid)" + String(repeating: "ef", count: 32)]
        _ = try await bob.refreshLiveFidInfo()
        _ = await bob.followHomeDock()
        let inbox = await bob.dockRegistry.inboxDockUrl
        XCTAssertEqual(inbox, bobDockHome)
    }

    // MARK: - sending

    /// The failure this whole seam exists for: a message for someone on
    /// a *different* server must go to that server, over a connection to
    /// it — not be handed to ours with a note asking it to forward.
    func testAMessageGoesDirectlyToTheRecipientsOwnDock() async throws {
        let alice = try await makeSession(privkey: alicePriv, label: "alice", ownDock: aliceDock)
        let bob = try await makeSession(privkey: bobPriv, label: "bob", ownDock: bobDock)
        network.homeByFid[bob.liveFid] = [ServiceName.dock: bobDockHome]

        try await sendP2P(from: alice, to: bob, "over here")

        XCTAssertEqual(network.items(at: bobDock).count, 1, "landed on Bob's DOCK")
        XCTAssertTrue(network.items(at: aliceDock).isEmpty, "and not on ours")
        // A direct put is one hop: there is nothing to forward to,
        // because the connection already ends at the target.
        XCTAssertNil(network.lastPut(at: bobDock)?.params["targetDockUrl"])
    }

    /// A square's messages belong on the square's server, whoever sends
    /// them and whatever server the sender is configured with.
    func testASquareMessageGoesToTheSquaresOwnDock() async throws {
        let alice = try await makeSession(privkey: alicePriv, label: "alice", ownDock: aliceDock)
        try await sendToSquare(from: alice, "hello all")

        XCTAssertEqual(network.items(at: squareDock).count, 1)
        XCTAssertTrue(network.items(at: aliceDock).isEmpty)
    }

    /// When the recipient's DOCK *is* ours, the same route resolves to
    /// the connection we already hold and the put is a plain local
    /// store — no second socket, no forwarding field.
    func testARecipientOnOurOwnDockIsAPlainLocalStore() async throws {
        let alice = try await makeSession(privkey: alicePriv, label: "alice", ownDock: aliceDock)
        let bob = try await makeSession(privkey: bobPriv, label: "bob", ownDock: aliceDock)
        // Spelled differently from Alice's own — the same machine.
        network.homeByFid[bob.liveFid] = [ServiceName.dock: "fudp://dock.alice:8500"]

        try await sendP2P(from: alice, to: bob, "same roof")

        XCTAssertEqual(network.items(at: aliceDock).count, 1)
        XCTAssertNil(network.lastPut(at: aliceDock)?.params["targetDockUrl"])
        XCTAssertEqual(network.connectAttempts, 0, "the existing connection was reused")
    }

    // MARK: - receiving

    /// The other half of the reported failure: nothing arrives, because
    /// a group's messages rest on the group's DOCK and we were only ever
    /// asking our own.
    func testCollectPollsEveryGroupsDockAndNotJustOurOwn() async throws {
        let alice = try await makeSession(privkey: alicePriv, label: "alice", ownDock: aliceDock)
        let bob = try await makeSession(privkey: bobPriv, label: "bob", ownDock: bobDock)
        network.homeByFid[bob.liveFid] = [ServiceName.dock: bobDockHome]

        try await sendToSquare(from: alice, "hello all")
        try await sendP2P(from: alice, to: bob, "and privately")

        // Bob is a member of the square, so his registry knows to ask
        // the square's server for it.
        try bob.squares.upsert(Square(
            name: "The Square", members: [alice.liveFid, bob.liveFid],
            home: [ServiceName.dock: squareDock], id: squareId
        ))
        await bob.refreshDockRegistry()

        let targets = await bob.dockRegistry.fetchTargets()
        XCTAssertEqual(
            Set(targets.map(\.dockUrl)),
            ["fudp://dock.bob:8500", "fudp://dock.square:8500"]
        )

        let received = try await bob.courier.collect(as: bob.liveFid, privkey: bobPriv, now: at(60))
        XCTAssertEqual(received.filed, 2, "the square message and the private one")
        XCTAssertEqual(
            try bob.chat.page(Conversation.id(type: .square, targetId: squareId)).messages.map(\.content),
            ["hello all"]
        )
        XCTAssertEqual(
            try bob.chat.page(Conversation.id(type: .p2p, targetId: alice.liveFid)).messages.map(\.content),
            ["and privately"]
        )
    }

    /// A group's item is one copy that every member fetches. Deleting it
    /// after *we* have read it takes it from everyone who has not — so
    /// only items addressed to us alone are cleared, and the per-DOCK
    /// cursor is what stops the rest coming back.
    func testGroupItemsSurviveCollectionButOurOwnAreCleared() async throws {
        let alice = try await makeSession(privkey: alicePriv, label: "alice", ownDock: aliceDock)
        let bob = try await makeSession(privkey: bobPriv, label: "bob", ownDock: bobDock)
        network.homeByFid[bob.liveFid] = [ServiceName.dock: bobDockHome]

        try await sendToSquare(from: alice, "for the whole square")
        try await sendP2P(from: alice, to: bob, "for you only")

        try bob.squares.upsert(Square(
            name: "The Square", members: [alice.liveFid, bob.liveFid],
            home: [ServiceName.dock: squareDock], id: squareId
        ))
        await bob.refreshDockRegistry()
        _ = try await bob.courier.collect(as: bob.liveFid, privkey: bobPriv, now: at(60))

        XCTAssertEqual(
            network.items(at: squareDock).count, 1,
            "left for the members who have not read it yet"
        )
        XCTAssertTrue(
            network.items(at: bobDock).isEmpty,
            "addressed to us alone, so taking delivery clears it"
        )
    }

    /// One unreachable server must not silence the others. The failure
    /// is remembered so the next pass leaves it alone, rather than
    /// spending a timeout on it every cycle.
    func testAnUnreachableDockIsSkippedWithoutStoppingTheRest() async throws {
        let alice = try await makeSession(privkey: alicePriv, label: "alice", ownDock: aliceDock)
        let bob = try await makeSession(privkey: bobPriv, label: "bob", ownDock: bobDock)
        network.homeByFid[bob.liveFid] = [ServiceName.dock: bobDockHome]

        try await sendP2P(from: alice, to: bob, "still gets through")
        try bob.squares.upsert(Square(
            name: "The Square", members: [alice.liveFid, bob.liveFid],
            home: [ServiceName.dock: squareDock], id: squareId
        ))
        await bob.refreshDockRegistry()

        network.refuseConnections.insert("fudp://dock.square:8500")
        let received = try await bob.courier.collect(as: bob.liveFid, privkey: bobPriv, now: at(60))
        XCTAssertEqual(received.filed, 1, "the reachable DOCK still delivered")

        // Cooling down: the dead server is not dialled again straight away.
        let before = network.connectAttempts
        _ = await bob.dockRegistry.client(for: squareDock, now: at(61))
        XCTAssertEqual(network.connectAttempts, before, "not retried during the cooldown")

        // …and it is retried once the cooldown has passed.
        _ = await bob.dockRegistry.client(
            for: squareDock, now: at(60 + DockRegistry.retryCooldown + 1)
        )
        XCTAssertEqual(network.connectAttempts, before + 1)
    }

    /// A DOCK that answers 402 is up and wants paying, not down: it is
    /// reported as unpaid, left alone through the cooldown so it is not
    /// asked for the same refusal every pass, and its messages arrive
    /// intact once the balance is back.
    func testADockOutOfBalanceIsReportedUnpaidAndCollectedOnceToppedUp() async throws {
        let alice = try await makeSession(privkey: alicePriv, label: "alice", ownDock: aliceDock)
        let bob = try await makeSession(privkey: bobPriv, label: "bob", ownDock: bobDock)
        network.homeByFid[bob.liveFid] = [ServiceName.dock: bobDockHome]
        try await sendP2P(from: alice, to: bob, "held until paid")
        await bob.refreshDockRegistry()

        let bobServer = network.server(at: bobDock)
        bobServer.unpaid = true
        let refused = try await bob.courier.collect(as: bob.liveFid, privkey: bobPriv, now: at(60))
        XCTAssertEqual(refused.filed, 0)
        let unpaid = await bob.dockRegistry.unpaidDocks()
        XCTAssertEqual(unpaid.map(\.dockUrl), [FudpUrl.normalize(bobDock)])
        XCTAssertEqual(unpaid.first?.recipientIds, [bob.liveFid])
        XCTAssertTrue(unpaid.first?.message.contains("Insufficient balance") == true)

        let fetchesBefore = bobServer.fetchCount
        _ = try await bob.courier.collect(as: bob.liveFid, privkey: bobPriv, now: at(61))
        XCTAssertEqual(bobServer.fetchCount, fetchesBefore, "not asked again during the cooldown")

        bobServer.unpaid = false
        let paid = try await bob.courier.collect(
            as: bob.liveFid, privkey: bobPriv, now: at(60 + DockRegistry.retryCooldown + 1)
        )
        XCTAssertEqual(paid.filed, 1, "the held message arrives once the balance is back")
        let stillUnpaid = await bob.dockRegistry.unpaidDocks()
        XCTAssertTrue(stillUnpaid.isEmpty)
    }

    /// Saying "I have paid" skips the rest of the cooldown.
    func testRetryUnpaidAsksAgainOnTheNextPass() async throws {
        let bob = try await makeSession(privkey: bobPriv, label: "bob", ownDock: bobDock)
        await bob.refreshDockRegistry()
        await bob.dockRegistry.markUnpaid(bobDock, message: "Insufficient balance", now: at(0))
        let cooling = await bob.dockRegistry.isAwaitingPayment(bobDock, now: at(1))
        XCTAssertTrue(cooling)
        await bob.dockRegistry.retryUnpaid(bobDock)
        let afterRetry = await bob.dockRegistry.isAwaitingPayment(bobDock, now: at(1))
        XCTAssertFalse(afterRetry)
        let listed = await bob.dockRegistry.unpaidDocks()
        XCTAssertEqual(listed.count, 1, "still listed until a fetch actually succeeds")
    }

    /// A paid top-up is remembered through the 402s that keep coming
    /// until it confirms, turns "lapsed" if it never does, and the whole
    /// entry goes the moment the server serves again.
    func testASentTopUpConfirmsLapsesAndClearsOnTheFirstGoodFetch() async throws {
        let alice = try await makeSession(privkey: alicePriv, label: "alice", ownDock: aliceDock)
        let bob = try await makeSession(privkey: bobPriv, label: "bob", ownDock: bobDock)
        network.homeByFid[bob.liveFid] = [ServiceName.dock: bobDockHome]
        try await sendP2P(from: alice, to: bob, "after the top-up")
        await bob.refreshDockRegistry()

        let bobServer = network.server(at: bobDock)
        bobServer.unpaid = true
        _ = try await bob.courier.collect(as: bob.liveFid, privkey: bobPriv, now: at(0))
        let fresh = await bob.dockRegistry.unpaidDocks().first
        XCTAssertEqual(fresh?.stage(now: at(0)), .needsPayment)

        await bob.dockRegistry.markTopUpSent(bobDock, txid: "tx-1", now: at(10))
        // Not yet confirmed: the server still refuses, and is asked again
        // straight away rather than after the cooldown.
        _ = try await bob.courier.collect(as: bob.liveFid, privkey: bobPriv, now: at(11))
        let confirming = await bob.dockRegistry.unpaidDocks().first
        XCTAssertEqual(confirming?.stage(now: at(11)), .confirming(txid: "tx-1", sentAt: at(10)))
        XCTAssertEqual(
            confirming?.stage(now: at(10 + DockRegistry.topUpConfirmWindow + 1)),
            .lapsed(txid: "tx-1", sentAt: at(10))
        )

        bobServer.unpaid = false
        let paid = try await bob.courier.collect(
            as: bob.liveFid, privkey: bobPriv, now: at(11 + DockRegistry.retryCooldown + 1)
        )
        XCTAssertEqual(paid.filed, 1)
        let after = await bob.dockRegistry.unpaidDocks()
        XCTAssertTrue(after.isEmpty)
    }

    /// One fetch per server, not per entity: a group hosted on our own
    /// DOCK shares the round trip with our P2P inbox.
    func testEntitiesSharingAServerShareOneFetch() async throws {
        let alice = try await makeSession(privkey: alicePriv, label: "alice", ownDock: aliceDock)
        try alice.squares.upsert(Square(
            name: "The Square", members: [alice.liveFid],
            home: [ServiceName.dock: aliceDockHome], id: squareId
        ))
        await alice.refreshDockRegistry()

        let targets = await alice.dockRegistry.fetchTargets()
        XCTAssertEqual(targets.count, 1)
        XCTAssertEqual(targets.first?.dockUrl, "fudp://dock.alice:8500")
        XCTAssertEqual(Set(targets.first?.recipientIds ?? []), [alice.liveFid, squareId])
    }

    /// Living as a watch-only sub-identity must not disturb the poll
    /// set. The registry is keyed on the **main** FID, because the
    /// connection under it is handshaked with the main's key and the
    /// main's DOCK is the only one it can reach.
    ///
    /// Keying it on the *live* FID broke this twice over: the own-FID
    /// entry asked the main's server for items addressed to a FID it
    /// holds nothing for, and — since group membership is a test
    /// against that same FID — a watch-only identity belongs to no
    /// team, square or room, so a rebuild dropped **every group entry**
    /// and the square stopped being polled at all.
    func testAWatchOnlyIdentityDoesNotDisturbTheDockRegistry() async throws {
        let alice = try await makeSession(privkey: alicePriv, label: "alice", ownDock: aliceDock)
        try alice.squares.upsert(Square(
            name: "The Square", members: [alice.liveFid],
            home: [ServiceName.dock: aliceDockHome], id: squareId
        ))
        await alice.refreshDockRegistry()
        let asMain = await alice.dockRegistry.fetchTargets()

        // Switch to a watched FID and rebuild, exactly as opening the
        // Chat pane does.
        let watched = try alice.addWatchedFid(
            "FWatchedOnlyFidWithNoKeyAtAll000000", label: "watched"
        )
        try alice.switchLive(fid: watched.fid)
        await alice.refreshDockRegistry()

        let asWatched = await alice.dockRegistry.fetchTargets()
        XCTAssertEqual(asWatched, asMain, "the poll set is the main's, whoever is live")
        XCTAssertEqual(
            Set(asWatched.first?.recipientIds ?? []), [alice.mainFid, squareId],
            "still our own inbox and the square — not the watched FID, which this server holds nothing for"
        )
        XCTAssertFalse(
            asWatched.first?.recipientIds.contains(watched.fid) ?? true,
            "a sub-identity's mail does not rest in the main's DOCK"
        )
    }

    // MARK: - helpers

    private func sendP2P(
        from alice: ActiveSession, to bob: ActiveSession, _ text: String
    ) async throws {
        let conversationId = Conversation.id(type: .p2p, targetId: bob.liveFid)
        if try alice.conversations.get(id: conversationId) == nil {
            var thread = Conversation(id: conversationId, targetId: bob.liveFid, type: .p2p)
            thread.unreadCount = 0
            try alice.conversations.upsert(thread)
        }
        try alice.chat.sendText(
            text, in: conversationId, as: alice.liveFid,
            keys: .init(privkey: alicePriv, recipientPubkey: try pubkey(bobPriv)), now: t0
        )
        _ = try await alice.courier.drainOutbox(as: alice.liveFid, now: at(1))
    }

    // MARK: - square membership

    /// A join still waiting for the chain is read at once: its DOCK is
    /// registered from the home the join was broadcast with, before the
    /// squares store lists us.
    func testAWaitingSquareJoinIsReadBeforeItConfirms() async throws {
        let alice = try await makeSession(privkey: alicePriv, label: "alice", ownDock: aliceDock)
        let bob = try await makeSession(privkey: bobPriv, label: "bob", ownDock: bobDock)
        try await sendToSquare(from: alice, "welcome")

        bob.notePendingGroup(
            .square, id: squareId, name: "The Square", act: .join, txid: "tx-join",
            home: [ServiceName.dock: squareDock], now: Date()
        )
        await bob.refreshDockRegistry()
        let targets = await bob.dockRegistry.fetchTargets()
        XCTAssertTrue(targets.map(\.dockUrl).contains("fudp://dock.square:8500"))

        // Bob's store knows nothing of the square; the chain lists Alice.
        network.squareById[squareId] = ["id": squareId, "members": [alice.liveFid]]
        let received = try await bob.courier.collect(as: bob.liveFid, privkey: bobPriv, now: at(60))
        XCTAssertEqual(received.filed, 1)

        // And the gate lets him read but not yet send.
        let thread = Conversation(id: Conversation.id(type: .square, targetId: squareId), targetId: squareId, type: .square)
        let verdict = ChatGate.decide(bob.chatGateFacts(for: thread))
        XCTAssertFalse(verdict.canSend)
        XCTAssertTrue(verdict.showsComposer)
        XCTAssertTrue(verdict.reason?.contains("Joining") == true)
    }

    /// The DOCK checks nobody's membership, so the receiver does: a post
    /// from someone the chain does not list is dropped.
    func testASquareMessageFromANonMemberIsDropped() async throws {
        let alice = try await makeSession(privkey: alicePriv, label: "alice", ownDock: aliceDock)
        let bob = try await makeSession(privkey: bobPriv, label: "bob", ownDock: bobDock)
        try await sendToSquare(from: bob, "not a member yet")

        try alice.squares.upsert(Square(
            name: "The Square", members: [alice.liveFid],
            home: [ServiceName.dock: squareDock], id: squareId
        ))
        network.squareById[squareId] = ["id": squareId, "members": [alice.liveFid]]
        await alice.refreshDockRegistry()

        let received = try await alice.courier.collect(as: alice.liveFid, privkey: alicePriv, now: at(60))
        XCTAssertEqual(received.filed, 0)
        XCTAssertTrue(try alice.chat.page(Conversation.id(type: .square, targetId: squareId)).messages.isEmpty)
    }

    /// A member the local copy has not caught up with is asked about on
    /// the chain before anything is dropped.
    func testASenderWhoJoinedSinceTheLastSyncIsKept() async throws {
        let alice = try await makeSession(privkey: alicePriv, label: "alice", ownDock: aliceDock)
        let bob = try await makeSession(privkey: bobPriv, label: "bob", ownDock: bobDock)
        try await sendToSquare(from: bob, "just joined")

        try alice.squares.upsert(Square(
            name: "The Square", members: [alice.liveFid],
            home: [ServiceName.dock: squareDock], id: squareId
        ))
        network.squareById[squareId] = ["id": squareId, "members": [alice.liveFid, bob.liveFid]]
        await alice.refreshDockRegistry()

        let received = try await alice.courier.collect(as: alice.liveFid, privkey: alicePriv, now: at(60))
        XCTAssertEqual(received.filed, 1)
    }

    private func sendToSquare(from alice: ActiveSession, _ text: String) async throws {
        let conversationId = Conversation.id(type: .square, targetId: squareId)
        if try alice.conversations.get(id: conversationId) == nil {
            var thread = Conversation(id: conversationId, targetId: squareId, type: .square)
            thread.unreadCount = 0
            try alice.conversations.upsert(thread)
        }
        try alice.squares.upsert(Square(
            name: "The Square", members: [alice.liveFid],
            home: [ServiceName.dock: squareDock], id: squareId
        ))
        try alice.chat.sendText(text, in: conversationId, as: alice.liveFid, now: t0)
        _ = try await alice.courier.drainOutbox(as: alice.liveFid, now: at(1))
    }
}

// MARK: - a network of DOCKs

/// Several DOCK servers, each with its own store, addressed by URL —
/// what the single-server fake could not express.
private final class DockNetwork: @unchecked Sendable {

    struct Item {
        let id: String
        let recipients: [String]
        let payload: Data
    }

    struct Put {
        let params: [String: Any]
        let payload: Data
    }

    /// Every FID's `home`, answered by whichever server is asked —
    /// the chain is the same wherever you read it from.
    var homeByFid: [String: [String: String]] = [:]
    /// Square records as the chain holds them, answered to
    /// `base.getByIds` by whichever server is asked.
    var squareById: [String: [String: Any]] = [:]
    /// Service records as the chain holds them, by SID.
    var serviceById: [String: [String: Any]] = [:]
    /// How many `base.getByIds` lookups of services were made.
    var serviceLookups = 0
    /// URLs that refuse to accept a connection at all.
    var refuseConnections: Set<String> = []
    /// How many times opening a new client was *attempted* — successes
    /// and refusals alike, so a test can prove a connection was reused
    /// or a cooldown respected. Counting only successes would make a
    /// refused dial indistinguishable from one never made.
    private(set) var connectAttempts = 0

    private var servers: [String: DockServer] = [:]
    private var nextId = 1

    enum Failure: Error { case unreachable(String) }

    func server(at url: String) -> DockServer {
        let key = FudpUrl.normalize(url) ?? url
        if let existing = servers[key] { return existing }
        let server = DockServer(network: self)
        servers[key] = server
        return server
    }

    /// What ``DockRegistry`` calls to open a client for a URL.
    func connect(to url: String) throws -> DockServer {
        let key = FudpUrl.normalize(url) ?? url
        connectAttempts += 1
        if refuseConnections.contains(key) { throw Failure.unreachable(key) }
        return server(at: key)
    }

    func items(at url: String) -> [Item] { server(at: url).items }
    func lastPut(at url: String) -> Put? { server(at: url).lastPut }

    func mintId() -> String {
        defer { nextId += 1 }
        return "dock-\(nextId)"
    }
}

/// One DOCK server: takes items, hands them to whoever they are
/// addressed to, and answers `base.freerByIds` from the shared chain.
private final class DockServer: FapiCalling, @unchecked Sendable {

    var items: [DockNetwork.Item] = []
    var lastPut: DockNetwork.Put?
    /// Answer every paid call with FAPI's 402, as a server does once a
    /// FID's prepaid balance is spent.
    var unpaid = false
    private(set) var fetchCount = 0

    private unowned let network: DockNetwork

    init(network: DockNetwork) { self.network = network }

    func call(
        api: String, params: Data?, fcdsl: Data?, binary: Data?,
        sid: String?, via: String?, maxCost: Int64?, timeoutMs: Int
    ) async throws -> FapiClient.Reply {
        handle(api: api, params: params, fcdsl: fcdsl, binary: binary)
    }

    func callWithHashedBinary(
        api: String, params: Data?, binary: Data, dataHash: String?,
        sid: String?, via: String?, maxCost: Int64?, timeoutMs: Int
    ) async throws -> FapiClient.Reply {
        handle(api: api, params: params, fcdsl: nil, binary: binary)
    }

    private func handle(
        api: String, params: Data?, fcdsl: Data?, binary: Data?
    ) -> FapiClient.Reply {
        func json(_ data: Data?) -> [String: Any] {
            guard let data,
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
            else { return [:] }
            return obj
        }

        if api == "dock.fetch" { fetchCount += 1 }
        if unpaid, api.hasPrefix("dock.") {
            return reply(nil, code: 402, message: "Insufficient balance for egress fee: 1 satoshi")
        }

        switch api {
        case "base.freerByIds":
            let ids = json(fcdsl)["ids"] as? [String] ?? []
            var out: [String: Any] = [:]
            for id in ids {
                var record: [String: Any] = ["id": id]
                if let home = network.homeByFid[id] { record["home"] = home }
                out[id] = record
            }
            return reply(out.isEmpty ? nil : out)

        case "base.getByIds":
            let body = json(fcdsl)
            let entity = body["entity"] as? String
            guard entity == "square" || entity == "service" else { return reply(nil, code: 404, message: "no such entity") }
            if entity == "service" { network.serviceLookups += 1 }
            let ids = body["ids"] as? [String] ?? []
            var out: [String: Any] = [:]
            for id in ids {
                if let record = entity == "service" ? network.serviceById[id] : network.squareById[id] { out[id] = record }
            }
            return out.isEmpty ? reply(nil, code: 404, message: "not found") : reply(out)

        case "dock.put":
            let p = json(params)
            lastPut = DockNetwork.Put(params: p, payload: binary ?? Data())
            let id = network.mintId()
            items.append(DockNetwork.Item(
                id: id,
                recipients: p["recipients"] as? [String] ?? [],
                payload: binary ?? Data()
            ))
            return reply(["id": id, "size": (binary?.count ?? 0)])

        case "dock.fetch":
            let wanted = Set(json(params)["recipientIds"] as? [String] ?? [])
            // The cursor is the last item's [createTime, id]; the number minted
            // for an item stands for its time.
            func time(_ item: DockNetwork.Item) -> Int { Int(item.id.split(separator: "-").last ?? "") ?? 0 }
            let after = (json(fcdsl)["after"] as? [String])?.first.flatMap { Int($0) } ?? 0
            let matching = items.filter { !Set($0.recipients).isDisjoint(with: wanted) && time($0) > after }
            guard !matching.isEmpty else { return reply(nil, code: 404, message: "nothing waiting") }
            return reply(matching.map {
                [
                    "id": $0.id,
                    "recipients": $0.recipients,
                    "dataType": "IM",
                    "dataBase64": $0.payload.base64EncodedString(),
                ]
            }, last: matching.last.map { [String(time($0)), $0.id] })

        case "dock.delete":
            let id = json(params)["id"] as? String
            let before = items.count
            items.removeAll { $0.id == id }
            return items.count == before
                ? reply(nil, code: 404, message: "no such item")
                : reply(["deleted": true])

        default:
            return reply(nil, code: 404, message: "unhandled \(api)")
        }
    }

    private func reply(
        _ data: Any?, code: Int = 0, message: String = "ok", last: [String]? = nil
    ) -> FapiClient.Reply {
        var response = FapiResponse(code: code, message: message)
        response.last = last
        if let data {
            response.data = try? JSONSerialization.data(
                withJSONObject: data, options: [.fragmentsAllowed]
            )
        }
        return FapiClient.Reply(response: response, binary: nil, messageId: 1)
    }
}
