import XCTest
import FCTransport
@testable import FCDomain

/// When a server's balance becomes an ask to top it up: Android's rule
/// (a 402, or at most minus half the `minCredit`), once per cooldown, and
/// not while a top-up confirms.
final class ServerBalanceWatchTests: XCTestCase {

    private final class Asks: @unchecked Sendable {
        private let lock = NSLock()
        private var list: [ServerBalanceWatch.Ask] = []
        func add(_ a: ServerBalanceWatch.Ask) { lock.withLock { list.append(a) } }
        var all: [ServerBalanceWatch.Ask] { lock.withLock { list } }
    }

    private let url = "fudp://1.2.3.4:8500"

    private func reply(code: Int = 0, balance: Int64?, message: String? = nil) -> FapiClient.Reply {
        FapiClient.Reply(response: FapiResponse(code: code, message: message, balance: balance), binary: nil, messageId: 1)
    }

    private func watch(minCredit: String?, _ asks: Asks) -> ServerBalanceWatch {
        ServerBalanceWatch(lookup: { _ in minCredit.map { Service(minCredit: $0) } }, onAsk: { asks.add($0) })
    }

    /// The threshold is learned off the reply's path; let it land.
    private func settle(_ w: ServerBalanceWatch) async throws {
        w.observe(url: url, reply: reply(balance: Int64.max))
        try await Task.sleep(nanoseconds: 100_000_000)
    }

    func testPaymentRequiredAsksAtOnce() {
        let asks = Asks()
        let w = watch(minCredit: nil, asks)
        w.observe(url: url, reply: reply(code: 402, balance: -5, message: "Insufficient balance"))
        XCTAssertEqual(asks.all.count, 1)
        XCTAssertTrue(asks.all[0].paymentRequired)
        XCTAssertEqual(asks.all[0].message, "Insufficient balance")
    }

    func testLowBalanceWaitsForTheThresholdThenUsesHalfTheCredit() async throws {
        let asks = Asks()
        let w = watch(minCredit: "0.02", asks) // 2,000,000 sat credit: ask at -1,000,000
        w.observe(url: url, reply: reply(balance: -2_000_000))
        XCTAssertTrue(asks.all.isEmpty, "no threshold yet: only a 402 asks")
        try await settle(w)
        w.observe(url: url, reply: reply(balance: -999_999))
        XCTAssertTrue(asks.all.isEmpty)
        w.observe(url: url, reply: reply(balance: -1_000_000))
        XCTAssertEqual(asks.all.count, 1)
        XCTAssertFalse(asks.all[0].paymentRequired)
    }

    func testNoCreditMeansZero() async throws {
        let asks = Asks()
        let w = watch(minCredit: nil, asks)
        try await settle(w)
        w.observe(url: url, reply: reply(balance: 1))
        XCTAssertTrue(asks.all.isEmpty)
        w.observe(url: url, reply: reply(balance: 0))
        XCTAssertEqual(asks.all.count, 1)
    }

    func testOncePerCooldownPerServer() {
        let asks = Asks()
        let w = watch(minCredit: nil, asks)
        w.observe(url: url, reply: reply(code: 402, balance: nil))
        w.observe(url: url, reply: reply(code: 402, balance: nil))
        w.observe(url: "fudp://5.6.7.8:8500", reply: reply(code: 402, balance: nil))
        XCTAssertEqual(asks.all.map(\.url).count, 2)
    }

    func testNoAskWhileATopUpConfirms() {
        let asks = Asks()
        let w = watch(minCredit: nil, asks)
        w.markPaid(url, now: Date())
        w.observe(url: url, reply: reply(code: 402, balance: nil))
        XCTAssertTrue(asks.all.isEmpty)
    }
}
