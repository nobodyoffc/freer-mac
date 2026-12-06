import Foundation
import FCTransport

/// The main FID's prepaid account at one of its servers — BASE, DOCK, DISK
/// or CALL — and topping it up.
///
/// A FAPI server keeps a balance per FID and bills each call by the KB it
/// moves. Every reply carries that balance, even a refusal: a server
/// without the component asked for still answers "Component not found"
/// with the balance filled in, so one cheap probe reads it on any server,
/// a CALL-only relay included.
///
/// **Topping up never happens by itself.** It is an ordinary payment to the
/// service's dealer, which credits the payer once it sees the TX on chain —
/// through any server, so it is built and broadcast through BASE, never
/// through the server being paid (a DOCK/DISK/CALL-only server has no BASE
/// component to broadcast with). And it is always shown in the approval
/// dialog, with a note saying what it is for, even with "confirm before
/// signing" off: the user decides which coins, and how many coin-days, go.
public struct ServerAccount: Sendable, Equatable {
    /// The service's id, when known.
    public let sid: String?
    /// Where it was reached.
    public let url: String?
    /// Its record, for the name, the price and who to pay.
    public let service: Service?
    /// Satoshi; nil when the server did not say.
    public let balance: Int64?

    public init(sid: String?, url: String?, service: Service?, balance: Int64?) {
        self.sid = sid
        self.url = url
        self.service = service
        self.balance = balance
    }

    /// The name to show: the record's, else a short SID or the address.
    public var displayName: String {
        if let name = service?.stdName, !name.isEmpty { return name }
        if let sid { return String(sid.prefix(12)) + "…" }
        return url ?? "?"
    }

    /// Who a top-up pays.
    public var dealer: String? {
        if let d = service?.dealer?.trimmingCharacters(in: .whitespaces), !d.isEmpty { return d }
        return service?.dealerPubkey.flatMap(Service.dealerFid(ofPubkey:))
    }

    /// Satoshi per KB for estimates: the single price, else the dearer of
    /// in/out, so what is left is never overstated. Nil when unknown.
    public var pricePerKbSats: Int64? {
        Self.pricePerKbSats(of: service)
    }

    public static func pricePerKbSats(of service: Service?) -> Int64? {
        guard let service else { return nil }
        if let one = NoticeFee.satoshis(coinString: service.pricePerKB) { return one }
        let inSats = NoticeFee.satoshis(coinString: service.pricePerKBIn)
        let outSats = NoticeFee.satoshis(coinString: service.pricePerKBOut)
        switch (inSats, outSats) {
        case let (i?, o?): return max(i, o)
        case let (i?, nil): return i
        case let (nil, o?): return o
        default: return nil
        }
    }

    /// "0.0004 F/KB", or "In a / Out b F/KB", or nil.
    public static func priceText(of service: Service?) -> String? {
        guard let service else { return nil }
        if let one = service.pricePerKB?.trimmingCharacters(in: .whitespaces), !one.isEmpty {
            return String(localized: "\(one) F/KB")
        }
        let i = service.pricePerKBIn?.trimmingCharacters(in: .whitespaces) ?? ""
        let o = service.pricePerKBOut?.trimmingCharacters(in: .whitespaces) ?? ""
        guard !i.isEmpty || !o.isEmpty else { return nil }
        return String(localized: "In \(i.isEmpty ? "0" : i) / Out \(o.isEmpty ? "0" : o) F/KB")
    }

    public var priceText: String? { Self.priceText(of: service) }

    /// KB the balance buys: nil when the price is unknown, `Int64.max` when free.
    public var kbLeft: Int64? {
        guard let balance, let perKb = pricePerKbSats else { return nil }
        if perKb == 0 { return Int64.max }
        return max(0, balance) / perKb
    }

    /// "Balance 0.31 F · 0.0004 F/KB · 820 KB left", as far as known.
    public var summary: String? {
        var parts: [String] = []
        if let balance {
            parts.append(String(localized: "Balance \(NoticeFee.coinString(satoshis: balance)) F"))
        }
        if let priceText { parts.append(priceText) }
        if let kbLeft {
            parts.append(kbLeft == Int64.max
                         ? String(localized: "∞ KB left")
                         : String(localized: "\(kbLeft.formatted()) KB left"))
        }
        return parts.isEmpty ? nil : parts.joined(separator: " · ")
    }

    /// What a top-up suggests: 1000 KB at the price, or the service's
    /// minimum payment if more; at most 1 F, the payment limit.
    public var suggestedTopUpSats: Int64 {
        var sats = (pricePerKbSats ?? 0) * 1_000
        if let min = NoticeFee.satoshis(coinString: service?.minPayment), min > sats { sats = min }
        if sats <= 0 { sats = DockTopUp.floorSuggestionSats }
        return min(sats, NoticeFee.defaultMaxPayingSats)
    }
}

public enum ServerAccountFailure: Error, CustomStringConvertible {
    case unreachable(String)
    case noDealer(String)

    public var description: String {
        switch self {
        case .unreachable(let what):
            return String(localized: "Could not reach \(what).")
        case .noDealer(let name):
            return String(localized: "\(name) names no one to pay.")
        }
    }
}

extension ActiveSession {

    /// The main FID's account at a server: the BASE this app reads through
    /// (`isBase`), or the service `sid` / at `url`. One small probe for the
    /// balance; the record from the resolver's cache, else the chain.
    /// `component` (e.g. ``ServiceName/dock``) helps find a record by address.
    public func serverAccount(
        sid: String?, url: String?, isBase: Bool = false,
        component: String? = nil, timeoutMs: Int = 10_000
    ) async throws -> ServerAccount {
        var resolvedUrl = url
        if resolvedUrl == nil, let sid {
            resolvedUrl = await homeServices.resolve("(sid)" + sid, timeoutMs: timeoutMs)
        }
        let client: (any FapiCalling)?
        if isBase {
            client = fapi
        } else if let resolvedUrl {
            client = await dockRegistry.client(for: resolvedUrl)
        } else {
            client = nil
        }
        guard let client else {
            throw ServerAccountFailure.unreachable(sid.map { String($0.prefix(12)) + "…" } ?? url ?? "?")
        }

        // Any reply carries the balance, a refusal included.
        let reply = try await client.call(
            api: DockTopUp.probeApi, params: nil, fcdsl: nil, binary: nil,
            sid: nil, via: nil, maxCost: nil, timeoutMs: timeoutMs
        )

        let service = await serviceRecord(sid: sid, url: resolvedUrl, component: component, timeoutMs: timeoutMs)
        return ServerAccount(
            sid: sid ?? service?.id, url: resolvedUrl, service: service,
            balance: reply.response.balance
        )
    }

    /// The record of a server, cache first. Nil when the chain has none.
    func serviceRecord(sid: String?, url: String?, component: String?, timeoutMs: Int) async -> Service? {
        if let sid, let cached = await homeServices.cachedService(sid: sid) { return cached }
        if let url, let cached = await homeServices.cachedService(url: url) { return cached }
        if let sid, let fetched = try? await directory.serviceById(sid, timeoutMs: timeoutMs) { return fetched }
        if let url, let component {
            return try? await directory.service(at: url, offering: [component], timeoutMs: timeoutMs * 2)
        }
        return nil
    }

    /// Pay `amount` satoshis from the main FID to `account`'s dealer,
    /// through BASE. Always asks, with `note` on the dialog, whatever the
    /// confirm-before-signing setting says.
    @discardableResult
    public func payServer(
        _ account: ServerAccount, amount: Int64, note: String,
        feePerByte: Int64 = 1, timeoutMs: Int = 10_000
    ) async throws -> WalletService.SendResult {
        guard let dealer = account.dealer else {
            throw ServerAccountFailure.noDealer(account.displayName)
        }
        return try await walletAsking(note: note, over: fapi).send(
            fromAddress: mainFid, privkey: try mainPrikey(),
            to: dealer, amount: amount,
            feePerByte: feePerByte, timeoutMs: timeoutMs
        )
    }

    /// A wallet that shows every transaction it signs, with `note`, even
    /// with confirmation turned off: for paying a server, where the user
    /// asked to see each payment and the coin-days it spends.
    func walletAsking(note: String, over server: any FapiCalling) -> WalletService {
        let ask = txApprover
        return WalletService(
            fapi: server, cashes: cashes, recentActivity: recentActivity,
            approve: ask.map { ask in
                { preview in
                    var shown = preview
                    shown.note = note
                    return await ask(shown)
                }
            }
        )
    }
}
