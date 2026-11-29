import Foundation
import FCCore
import FCTransport

/// One OP_RETURN the chain indexed — Java's `fchData.OpReturn`. The id
/// is the txid of the transaction that carried it.
public struct OpReturnRecord: Decodable, Identifiable, Sendable, Equatable {
    public let id: String
    public let height: Int64?
    /// Block time, in seconds.
    public let time: Int64?
    /// Position of the transaction in its block.
    public let txIndex: Int?
    /// The text carved.
    public let opReturn: String?
    /// The address of the first input — who carved it.
    public let signer: String?
    /// The first output's address other than the signer's and the
    /// OP_RETURN's own.
    public let recipient: String?
    /// CoinDays the transaction destroyed.
    public let cdd: Int64?
    /// Satoshis paid to others.
    public let paid: Int64?

    public init(
        id: String, height: Int64? = nil, time: Int64? = nil, txIndex: Int? = nil,
        opReturn: String? = nil, signer: String? = nil, recipient: String? = nil,
        cdd: Int64? = nil, paid: Int64? = nil
    ) {
        self.id = id
        self.height = height
        self.time = time
        self.txIndex = txIndex
        self.opReturn = opReturn
        self.signer = signer
        self.recipient = recipient
        self.cdd = cdd
        self.paid = paid
    }
}

/// The carve history of a FID — Android's `OpReturnActivity`, over
/// `base.search` against the `opreturn` index. Needs no key: what is
/// carved is public.
public struct OpReturnService {

    /// The index this reads. Java's `IndicesNames.OPRETURN`.
    public static let index = "opreturn"

    public enum Failure: Error, CustomStringConvertible {
        case fapiNonZeroCode(api: String, code: Int, message: String?)
        case underlying(Error)

        public var description: String {
            switch self {
            case let .fapiNonZeroCode(api, code, message):
                return "OpReturnService: \(api) returned code=\(code) message=\(message ?? "<nil>")"
            case .underlying(let e):
                return "OpReturnService: \(e)"
            }
        }
    }

    public struct Page: Sendable {
        public let records: [OpReturnRecord]
        /// The server's cursor for the next page; feed it back as `after`.
        public let last: [String]?
        public let total: Int64?

        public init(records: [OpReturnRecord], last: [String]?, total: Int64?) {
            self.records = records
            self.last = last
            self.total = total
        }
    }

    public let fapi: any FapiCalling

    public init(fapi: any FapiCalling) {
        self.fapi = fapi
    }

    /// The query for one page of what `signer` carved: newest first,
    /// by block and then by place in the block, as Android sorts it.
    /// Apart from the call so a test can read it.
    public static func fcdsl(signer: String, after: [String]?, size: Int) -> [String: Any] {
        var dict: [String: Any] = [
            "entity": index,
            "query": ["terms": ["fields": ["signer"], "values": [signer]]],
            "sort": [
                ["field": "height", "order": "desc"],
                ["field": "txIndex", "order": "desc"]
            ],
            "size": String(size)
        ]
        if let after, !after.isEmpty { dict["after"] = after }
        return dict
    }

    /// One page of what `signer` carved, newest first.
    public func fetch(
        signer: String,
        after: [String]? = nil,
        size: Int = 30,
        timeoutMs: Int = 15_000
    ) async throws -> Page {
        let body: Data
        do {
            body = try JSONSerialization.data(
                withJSONObject: Self.fcdsl(signer: signer, after: after, size: size),
                options: [.sortedKeys]
            )
        } catch {
            throw Failure.underlying(error)
        }
        let reply = try await fapi.call(
            api: "base.search",
            params: nil, fcdsl: body, binary: nil,
            sid: nil, via: nil, maxCost: nil,
            timeoutMs: timeoutMs
        )
        let resp = reply.response
        if let code = resp.code, code != 0 {
            // The server's "nothing matched": a FID that never carved.
            if code == 404 { return Page(records: [], last: nil, total: 0) }
            throw Failure.fapiNonZeroCode(api: "base.search", code: code, message: resp.message)
        }
        guard let data = resp.data else {
            return Page(records: [], last: resp.last, total: resp.total)
        }
        do {
            let records = try JSONDecoder().decode([OpReturnRecord].self, from: data)
            return Page(records: records.filter { !$0.id.isEmpty }, last: resp.last, total: resp.total)
        } catch {
            throw Failure.underlying(error)
        }
    }
}
