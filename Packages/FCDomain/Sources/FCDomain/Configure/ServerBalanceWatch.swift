import Foundation
import FCTransport

/// Notices when the main FID's prepaid balance at a FAPI server — BASE,
/// a DOCK, a DISK — is spent or about to be, so the app can ask the user
/// to top it up, as Android's `RechargeNotifier` does.
///
/// Every FAPI reply carries the balance, and a server whose balance and
/// credit are spent answers 402 to everything. Each client the app opens
/// hands its replies to ``observe(url:reply:)``; nothing here pays.
///
/// **When it asks** — Android's rule (`AutoRechargeManager.claimAsk`):
/// on a 402, or when the balance is at or below minus half the service's
/// `minCredit` (0 when it publishes none). The threshold needs the
/// service's record, found once per server off the reply's path; until
/// then only a 402 asks. One ask per server per ``askCooldown``, and none
/// while a top-up sent from here confirms.
public final class ServerBalanceWatch: @unchecked Sendable {

    /// A server whose balance wants topping up.
    public struct Ask: Sendable, Equatable, Identifiable {
        /// Normalised — see ``FudpUrl``.
        public let url: String
        /// Satoshi, as the server last said; nil when it did not.
        public let balance: Int64?
        /// The server refused for want of balance (402), rather than warned.
        public let paymentRequired: Bool
        /// The server's own words with a 402.
        public let message: String?
        public var id: String { url }
    }

    /// Android's `AutoRechargeManager.ASK_COOLDOWN_MS`.
    public static let askCooldown: TimeInterval = 10 * 60

    private enum Threshold {
        case pending
        case known(Int64)
    }

    private let lock = NSLock()
    private var thresholds: [String: Threshold] = [:]
    private var lastAsk: [String: Date] = [:]
    private var paidAt: [String: Date] = [:]
    private let lookup: @Sendable (String) async -> Service?
    private let onAsk: @Sendable (Ask) -> Void

    /// - parameters:
    ///   - lookup: the service at a URL, for its `minCredit`; nil if unknown.
    ///   - onAsk: called, on the replying task, when a server wants paying.
    public init(lookup: @escaping @Sendable (String) async -> Service?,
                onAsk: @escaping @Sendable (Ask) -> Void) {
        self.lookup = lookup
        self.onAsk = onAsk
    }

    /// A reply from the server at `url`.
    public func observe(url: String, reply: FapiClient.Reply) {
        let response = reply.response
        let paymentRequired = response.code == DockService.Failure.paymentRequiredCode
        guard paymentRequired || response.balance != nil else { return }
        let key = FudpUrl.normalize(url) ?? url
        let now = Date()
        var startLookup = false
        let due: Bool = lock.withLock {
            let threshold: Int64?
            switch thresholds[key] {
            case .none:
                thresholds[key] = .pending
                startLookup = true
                threshold = nil
            case .pending:
                threshold = nil
            case .known(let t):
                threshold = t
            }
            let low = paymentRequired
                || (threshold.map { t in response.balance.map { $0 <= t } ?? false } ?? false)
            if let paid = paidAt[key] {
                // A top-up is on its way: asking again is how a second
                // payment for one shortfall happens.
                if !low { paidAt[key] = nil }
                else if now.timeIntervalSince(paid) < DockRegistry.topUpConfirmWindow { return false }
            }
            guard low else { return false }
            if let last = lastAsk[key], now.timeIntervalSince(last) < Self.askCooldown { return false }
            lastAsk[key] = now
            return true
        }
        if startLookup {
            Task { [lookup] in
                let service = await lookup(key)
                let t = Self.threshold(of: service)
                lock.withLock { thresholds[key] = .known(t) }
            }
        }
        if due {
            onAsk(Ask(url: key, balance: response.balance, paymentRequired: paymentRequired,
                      message: paymentRequired ? response.message : nil))
        }
    }

    /// A top-up to `url` was broadcast: no asking until it confirms or the confirm window passes.
    public func markPaid(_ url: String, now: Date = Date()) {
        let key = FudpUrl.normalize(url) ?? url
        lock.withLock { paidAt[key] = now }
    }

    /// The user put the ask off: not again for ``askCooldown``.
    public func snooze(_ url: String, now: Date = Date()) {
        let key = FudpUrl.normalize(url) ?? url
        lock.withLock { lastAsk[key] = now }
    }

    /// Minus half the service's `minCredit`, else 0.
    static func threshold(of service: Service?) -> Int64 {
        guard let credit = NoticeFee.satoshis(coinString: service?.minCredit), credit > 0 else { return 0 }
        return -(credit / 2)
    }
}

extension ActiveSession {

    /// The service at `url`, for ``ServerBalanceWatch``'s threshold: the
    /// resolver's cache, else the server's own free PONG advert. Never
    /// a billed call, which a broke server would refuse.
    public func balanceWatchService(at url: String) async -> Service? {
        if let cached = await homeServices.cachedService(url: url) { return cached }
        guard let asker = await dockRegistry.client(for: url) as? PongInfoAsking,
              let info = try? await asker.pongInfo(timeoutMs: 5_000) else { return nil }
        return DockTopUp.services(fromPongInfo: info).first
    }
}
