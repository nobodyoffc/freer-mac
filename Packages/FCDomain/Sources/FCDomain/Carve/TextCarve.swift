import Foundation
import FCCore

/// Carving free text into the chain — Android's Carve screen
/// (`CarveActivity`): an OP_RETURN of whatever the user writes, and
/// optionally payments to any number of people in the same transaction.
///
/// **No CoinDays are required.** Android's Carve passes `cd = 0`: the
/// CoinDays rule belongs to FEIP protocol carves, which a parser ignores
/// without them, and free text is no protocol.
///
/// The transaction goes through the composed-transaction path
/// (``ActiveSession/sendAdvancedFromLive(info:inputCashes:bestHeight:timeoutMs:)``),
/// which claims the coins, asks for approval, signs and broadcasts; only
/// the choice of coins is made here.
public enum TextCarve {

    /// The most text one carve holds, in UTF-8 bytes. The same ceiling
    /// every FEIP carve in the app keeps to.
    public static let maxBytes = MailFeip.maxOpReturnSize

    public struct Payment: Equatable, Sendable {
        public var fid: String
        /// Satoshis.
        public var amount: Int64

        public init(fid: String, amount: Int64) {
            self.fid = fid
            self.amount = amount
        }
    }

    public enum Failure: Error, CustomStringConvertible, Equatable {
        case emptyText
        case tooLong(bytes: Int)
        case badPayment(String)

        public var description: String {
            switch self {
            case .emptyText:
                return "Nothing to carve: the text is empty."
            case .tooLong(let bytes):
                return "The text is \(bytes) bytes; one carve holds at most \(TextCarve.maxBytes)."
            case .badPayment(let fid):
                return "The payment to \(fid) needs a valid FID and an amount above zero."
            }
        }
    }

    /// The document for `text` and `payments` from `sender`, with the
    /// inputs that fund it chosen from `cashes`. Pure: the same cashes
    /// give the same choice, so it can be tested without a wallet.
    public static func compose(
        sender: String,
        text: String,
        payments: [Payment],
        cashes: [Cash],
        feePerByte: Int64 = 1
    ) throws -> (info: RawTxInfo, inputs: [Cash]) {
        let bytes = Data(text.utf8).count
        guard bytes > 0, !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw Failure.emptyText
        }
        guard bytes <= maxBytes else { throw Failure.tooLong(bytes: bytes) }
        for payment in payments where payment.amount <= 0
            || (try? FchAddress(fid: payment.fid, expectedVersionByte: nil)) == nil {
            throw Failure.badPayment(payment.fid)
        }

        let plan = try CoinSelector.selectForCarve(
            cashes: cashes,
            opReturnByteCount: bytes,
            feePerByte: feePerByte,
            requiredCd: 0,
            payAmount: payments.reduce(0) { $0 + $1.amount },
            payOutputCount: payments.count
        )
        let info = RawTxInfo(
            sender: sender,
            feeRate: RawTxInfo.feeRate(satsPerByte: feePerByte),
            inputs: plan.selected.map(RawTxInfo.Slot.input(from:)),
            outputs: payments.isEmpty ? nil : payments.map { .output(to: $0.fid, amount: $0.amount) },
            opReturn: text,
            changeTo: sender
        )
        return (info, plan.selected)
    }

    /// The document as Android's Carve copies it: outputs and text, no
    /// inputs — whoever signs it chooses the coins.
    public static func document(sender: String, text: String, payments: [Payment]) -> RawTxInfo {
        RawTxInfo(
            sender: sender,
            outputs: payments.isEmpty ? nil : payments.map { .output(to: $0.fid, amount: $0.amount) },
            opReturn: text.isEmpty ? nil : text
        )
    }
}

extension ActiveSession {

    /// The live FID's cash that a carve may spend: plain P2PKH coins not
    /// already promised to another transaction.
    private func carveSpendable(feePerByte: Int64) async throws -> (cashes: [Cash], bestHeight: Int64) {
        let snapshot = try await wallet.refreshCashes(forFid: liveFid)
        let hash160 = try FchAddress(fid: liveFid).hash160
        let cashes = snapshot.cashes.filter {
            !$0.pendingSpend && $0.withinUnconfirmedChainLimit && $0.locksToP2PKH(hash160: hash160)
        }
        return (cashes, snapshot.bestHeight ?? 0)
    }

    /// Carve `text`, paying `payments` in the same transaction, from the
    /// live FID. Asks for approval as every send does.
    public func carveTextFromLive(
        _ text: String,
        payments: [TextCarve.Payment] = [],
        feePerByte: Int64 = 1
    ) async throws -> WalletService.SendResult {
        let (cashes, bestHeight) = try await carveSpendable(feePerByte: feePerByte)
        let (info, inputs) = try TextCarve.compose(
            sender: liveFid, text: text, payments: payments,
            cashes: cashes, feePerByte: feePerByte
        )
        return try await sendAdvancedFromLive(info: info, inputCashes: inputs, bestHeight: bestHeight)
    }

    /// The watch-only half: the same transaction, unsigned, to be signed
    /// where the key lives.
    public func unsignedTextCarveFromLive(
        _ text: String,
        payments: [TextCarve.Payment] = [],
        feePerByte: Int64 = 1
    ) async throws -> WalletService.UnsignedSendResult {
        let (cashes, bestHeight) = try await carveSpendable(feePerByte: feePerByte)
        let (info, _) = try TextCarve.compose(
            sender: liveFid, text: text, payments: payments,
            cashes: cashes, feePerByte: feePerByte
        )
        return try buildUnsignedAdvancedFromLive(info: info, bestHeight: bestHeight)
    }

    /// Reads the carve history (`base.search` over entity `opreturn`).
    /// Needs no key.
    public var opReturnService: OpReturnService {
        OpReturnService(fapi: fapi)
    }
}
