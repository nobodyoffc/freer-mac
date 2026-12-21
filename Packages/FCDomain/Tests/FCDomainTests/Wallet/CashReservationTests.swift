import XCTest
import FCCore
import FCTransport
@testable import FCDomain

/// Two transactions being built at once must not choose the same
/// cash.
///
/// This is the normal case in this app, not an exotic one: the chat
/// outbox, mail retries and contact syncs all carve in the background
/// while the user is doing something in a pane. Coin selection is
/// largest-first and deterministic, so two builds reading the same
/// snapshot make *identical* choices — and the second broadcast is
/// rejected by the node as a mempool conflict.
final class CashReservationTests: XCTestCase {

    private var baseDir: URL!

    override func setUpWithError() throws {
        baseDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("CashReservationTests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: baseDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        if let baseDir { try? FileManager.default.removeItem(at: baseDir) }
    }

    private func makeSessions(passwords pwds: [String], fapi: any FapiCalling) throws -> [ActiveSession] {
        let mgr = try ConfigureManager(baseDirectory: baseDir)
        let configure = try mgr.createConfigure(
            password: Data("reservation-tests".utf8), kdfKind: .legacySha256
        )
        var sessions: [ActiveSession] = []
        for (i, pwd) in pwds.enumerated() {
            let priv = Hash.sha256(Data(pwd.utf8))
            let info = try configure.addMain(privkey: priv, label: "L\(i)")
            sessions.append(try configure.unlockMain(fid: info.fid, fapi: fapi))
        }
        return sessions
    }

    private func cash(owner: String, txidByte: UInt8, index: Int, value: Int64, cd: Int64 = 10) throws -> Cash {
        let txid = String(repeating: String(format: "%02x", txidByte), count: 32)
        let h160 = try FchAddress(fid: owner).hash160
        return Cash(
            id: try Cash.makeId(birthTxId: txid, birthIndex: index),
            owner: owner, value: value, type: "P2PKH",
            birthTxId: txid, birthIndex: index,
            lockScript: Cash.canonicalP2PKHLockScript(hash160: h160),
            birthHeight: 900, cd: cd
        )
    }

    /// Broadcast-only mock that hands back a distinct txid per call,
    /// so two transactions can be told apart.
    private func broadcastOnly(_ mock: MockFapiClient) {
        let counter = Counter()
        mock.responder = { _ in
            let n = counter.next()
            return try makeResponse(data: String(repeating: String(format: "%02x", UInt8(n)), count: 32))
        }
    }

    private final class Counter: @unchecked Sendable {
        private let lock = NSLock()
        private var value = 0
        func next() -> Int {
            lock.lock(); defer { lock.unlock() }
            value += 1
            return value
        }
    }

    // MARK: - the point

    /// Two sends, back to back, from a wallet holding two cashes
    /// either of which could fund either payment. Without reservation
    /// both pick the larger one; with it, the second picks the other.
    func testASecondTransactionPicksDifferentInputs() async throws {
        let mock = MockFapiClient()
        let sessions = try makeSessions(passwords: ["res-a", "res-b"], fapi: mock)
        let alice = sessions[0]
        let bob = sessions[1]
        broadcastOnly(mock)

        let big = try cash(owner: alice.mainFid, txidByte: 0xA1, index: 0, value: 1_000_000)
        let small = try cash(owner: alice.mainFid, txidByte: 0xB2, index: 0, value: 900_000)
        try alice.cashes.save(CashSnapshot(
            addr: alice.mainFid, cashes: [big, small],
            bestHeight: 1_000, watermarkHeight: 1_000
        ))

        let first = try await alice.sendFromLive(
            to: bob.mainFid, amount: 400_000, useCache: true
        )
        let second = try await alice.sendFromLive(
            to: bob.mainFid, amount: 400_000, useCache: true
        )

        let firstIds = Set(first.plan.selected.compactMap(\.id))
        let secondIds = Set(second.plan.selected.compactMap(\.id))
        XCTAssertFalse(firstIds.isEmpty)
        XCTAssertTrue(
            firstIds.isDisjoint(with: secondIds),
            "the second transaction reused an input the first one already spent"
        )
    }

    /// The same, with the two builds genuinely interleaved rather than
    /// sequential — a background carve racing a payment.
    func testConcurrentCarveAndSendDoNotCollide() async throws {
        let mock = MockFapiClient()
        let sessions = try makeSessions(passwords: ["race-a", "race-b"], fapi: mock)
        let alice = sessions[0]
        let bob = sessions[1]
        broadcastOnly(mock)

        let cashes = try (0..<4).map {
            try cash(owner: alice.mainFid, txidByte: UInt8(0xC0 + $0), index: $0, value: 500_000)
        }
        try alice.cashes.save(CashSnapshot(
            addr: alice.mainFid, cashes: cashes,
            bestHeight: 1_000, watermarkHeight: 1_000
        ))

        async let payment = alice.wallet.send(
            fromAddress: alice.mainFid, privkey: try alice.mainPrikey(),
            to: bob.mainFid, amount: 100_000, useCache: true
        )
        async let carve = alice.wallet.carve(
            fromAddress: alice.mainFid, privkey: try alice.mainPrikey(),
            opReturn: #"{"type":"FEIP","sn":"1","ver":"5"}"#, useCache: true
        )

        let (paid, carved) = try await (payment, carve)
        let paidIds = Set(paid.plan.selected.compactMap(\.id))
        let carvedIds = Set(carved.plan.selected.compactMap(\.id))
        XCTAssertTrue(
            paidIds.isDisjoint(with: carvedIds),
            "a background carve and a payment funded themselves from the same cash"
        )
    }

    // MARK: - cashes the user chose

    /// A cash whose CoinDays stay as stated: with no birth height the
    /// wallet has nothing to recompute them from.
    private func cdCash(owner: String, txidByte: UInt8, value: Int64, cd: Int64) throws -> Cash {
        var c = try cash(owner: owner, txidByte: txidByte, index: 0, value: value, cd: cd)
        c.birthHeight = nil
        return c
    }

    /// A rating or square update names its own cashes, as Android's
    /// CashActivity pick does: the carve spends exactly those — not the
    /// largest, not one more — so their coin-days are the weight.
    func testACarveWithChosenInputsSpendsExactlyThose() async throws {
        let mock = MockFapiClient()
        let alice = try makeSessions(passwords: ["chosen-a"], fapi: mock)[0]
        broadcastOnly(mock)

        let big = try cdCash(owner: alice.mainFid, txidByte: 0xA1, value: 900_000, cd: 5)
        let small = try cdCash(owner: alice.mainFid, txidByte: 0xA2, value: 200_000, cd: 40)
        try alice.cashes.save(CashSnapshot(
            addr: alice.mainFid, cashes: [big, small],
            bestHeight: 1_000, watermarkHeight: 1_000
        ))

        let carved = try await alice.wallet.carve(
            fromAddress: alice.mainFid, privkey: try alice.mainPrikey(),
            opReturn: #"{"type":"FEIP","sn":"1","ver":"5"}"#,
            minimumCd: 30, useCache: true, inputs: [small]
        )
        XCTAssertEqual(carved.plan.selected.compactMap(\.id), [small.id].compactMap { $0 })
    }

    /// Chosen cashes whose coin-days fall short are refused, not topped
    /// up behind the user's back.
    func testChosenInputsBelowTheRequiredCoinDaysAreRefused() async throws {
        let mock = MockFapiClient()
        let alice = try makeSessions(passwords: ["chosen-b"], fapi: mock)[0]
        broadcastOnly(mock)

        let big = try cdCash(owner: alice.mainFid, txidByte: 0xB1, value: 900_000, cd: 500)
        let small = try cdCash(owner: alice.mainFid, txidByte: 0xB2, value: 200_000, cd: 3)
        try alice.cashes.save(CashSnapshot(
            addr: alice.mainFid, cashes: [big, small],
            bestHeight: 1_000, watermarkHeight: 1_000
        ))

        do {
            _ = try await alice.wallet.carve(
                fromAddress: alice.mainFid, privkey: try alice.mainPrikey(),
                opReturn: #"{"type":"FEIP","sn":"1","ver":"5"}"#,
                minimumCd: 30, useCache: true, inputs: [small]
            )
            XCTFail("a carve short of its coin-days went through")
        } catch {
            XCTAssertFalse(mock.recorded.contains { $0.api.contains("broadcast") },
                           "nothing should have been broadcast")
        }
    }

    /// **The post-send write is a read-modify-write of the same ledger
    /// the claim guards.** It ran outside ``CashLedgerLock``, so a
    /// send that read the snapshot before a concurrent carve's claim
    /// landed wrote that stale copy back afterwards — erasing the
    /// carve's reservation and leaving the wallet offering a cash that
    /// was already in a broadcast transaction.
    ///
    /// **This pins the invariant, it does not reproduce the race.** The
    /// window between the stale read and the write is a few
    /// microseconds of in-memory work, and running the two operations
    /// concurrently does not reliably land inside it — the unlocked
    /// version passes this test too. It is here so that a future change
    /// which drops reservations in the ordinary, non-racing path is
    /// caught; the locking itself is argued from the code, not from a
    /// red test.
    func testAPostSendUpdateDoesNotEraseAConcurrentReservation() async throws {
        let mock = MockFapiClient()
        let sessions = try makeSessions(passwords: ["post-send-a", "post-send-b"], fapi: mock)
        let alice = sessions[0]
        let bob = sessions[1]
        broadcastOnly(mock)

        // A fresh ledger per round, with cashes the previous round
        // cannot have touched.
        for round in 0..<8 {
            let cashes = try (0..<6).map {
                try cash(
                    owner: alice.mainFid, txidByte: UInt8(0x40 + round * 8 + $0),
                    index: $0, value: 500_000
                )
            }
            try alice.cashes.save(CashSnapshot(
                addr: alice.mainFid, cashes: cashes,
                bestHeight: 1_000, watermarkHeight: 1_000
            ))

            async let payment = alice.wallet.send(
                fromAddress: alice.mainFid, privkey: try alice.mainPrikey(),
                to: bob.mainFid, amount: 100_000, useCache: true
            )
            async let carve = alice.wallet.carve(
                fromAddress: alice.mainFid, privkey: try alice.mainPrikey(),
                opReturn: #"{"type":"FEIP","sn":"1","ver":"5"}"#, useCache: true
            )
            let (paid, carved) = try await (payment, carve)

            let snap = try XCTUnwrap(alice.cashes.snapshot(forAddress: alice.mainFid))
            let spent = Set(
                (paid.plan.selected + carved.plan.selected).compactMap(\.id)
            )
            for id in spent {
                let row = try XCTUnwrap(
                    snap.cashes.first { $0.id == id },
                    "round \(round): cash \(id) vanished from the ledger"
                )
                XCTAssertTrue(
                    row.pendingSpend,
                    "round \(round): cash \(id) is in a broadcast transaction but the "
                        + "wallet no longer has it reserved"
                )
            }
        }
    }

    /// A claim is a loan, not a forfeiture: a refused transaction has
    /// to give the cash back, or the user quietly loses the use of it.
    func testARefusedTransactionReleasesItsInputs() async throws {
        let mock = MockFapiClient()
        let sessions = try makeSessions(passwords: ["release-a", "release-b"], fapi: mock)
        let alice = sessions[0]
        let bob = sessions[1]
        broadcastOnly(mock)

        let only = try cash(owner: alice.mainFid, txidByte: 0xD3, index: 0, value: 1_000_000)
        try alice.cashes.save(CashSnapshot(
            addr: alice.mainFid, cashes: [only],
            bestHeight: 1_000, watermarkHeight: 1_000
        ))

        alice.txApprover = { _ in .decline }
        do {
            _ = try await alice.sendFromLive(to: bob.mainFid, amount: 100_000, useCache: true)
            XCTFail("expected the refusal to throw")
        } catch WalletService.Failure.declinedByUser {
            // expected
        }

        let snap = try XCTUnwrap(try alice.cashes.snapshot(forAddress: alice.mainFid))
        XCTAssertFalse(
            try XCTUnwrap(snap.cashes.first { $0.id == only.id }).pendingSpend,
            "a declined transaction must not leave its inputs reserved"
        )

        // And the cash really is usable again.
        alice.txApprover = { _ in .approve }
        _ = try await alice.sendFromLive(to: bob.mainFid, amount: 100_000, useCache: true)
    }

    /// A rejected broadcast releases too — the node never took it, so
    /// nothing is pending.
    func testAFailedBroadcastReleasesItsInputs() async throws {
        let mock = MockFapiClient()
        let sessions = try makeSessions(passwords: ["bcast-a", "bcast-b"], fapi: mock)
        let alice = sessions[0]
        let bob = sessions[1]
        mock.responder = { _ in FapiResponse(code: 1, message: "rejected") }

        let only = try cash(owner: alice.mainFid, txidByte: 0xE4, index: 0, value: 1_000_000)
        try alice.cashes.save(CashSnapshot(
            addr: alice.mainFid, cashes: [only],
            bestHeight: 1_000, watermarkHeight: 1_000
        ))

        do {
            _ = try await alice.sendFromLive(to: bob.mainFid, amount: 100_000, useCache: true)
            XCTFail("expected the broadcast failure to throw")
        } catch {
            // expected
        }

        let snap = try XCTUnwrap(try alice.cashes.snapshot(forAddress: alice.mainFid))
        XCTAssertFalse(try XCTUnwrap(snap.cashes.first { $0.id == only.id }).pendingSpend)
    }

    /// One cash, two payments: the second is funded by the *change*
    /// the first one minted, not by the original — which is both
    /// features working together, reservation keeping the spent input
    /// out and the unconfirmed-chain rule letting the change straight
    /// back in.
    func testTheSecondTransactionSpendsTheFirstsChange() async throws {
        let mock = MockFapiClient()
        let sessions = try makeSessions(passwords: ["chain-a", "chain-b"], fapi: mock)
        let alice = sessions[0]
        let bob = sessions[1]
        broadcastOnly(mock)

        let only = try cash(owner: alice.mainFid, txidByte: 0xF5, index: 0, value: 1_000_000)
        try alice.cashes.save(CashSnapshot(
            addr: alice.mainFid, cashes: [only],
            bestHeight: 1_000, watermarkHeight: 1_000
        ))

        let first = try await alice.sendFromLive(to: bob.mainFid, amount: 100_000, useCache: true)
        let second = try await alice.sendFromLive(to: bob.mainFid, amount: 100_000, useCache: true)

        let secondInput = try XCTUnwrap(second.plan.selected.first)
        XCTAssertNotEqual(secondInput.id, only.id, "the spent cash must not fund a second transaction")
        XCTAssertEqual(secondInput.birthTxId, first.remoteTxid, "it should be the first tx's change")
        XCTAssertEqual(secondInput.unconfirmedDepth, 1)

        // And the chain of depths keeps counting.
        let snap = try XCTUnwrap(try alice.cashes.snapshot(forAddress: alice.mainFid))
        let secondChangeId = try Cash.makeId(birthTxId: second.remoteTxid, birthIndex: 1)
        XCTAssertEqual(
            try XCTUnwrap(snap.cashes.first { $0.id == secondChangeId }).unconfirmedDepth, 2
        )
    }
}
