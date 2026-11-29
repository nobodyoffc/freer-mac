import XCTest
@testable import FCDomain
import FCCore

final class TextCarveTests: XCTestCase {

    private let sender = "FEk41Kqjar45fLDriztUDTUkdki7mmcjWK"
    private let payee = "F86zoAvNaQxEuYyvQssV5WxEzapNaiDtTW"

    private func cash(_ value: Int64, txidByte: UInt8 = 0xAA) -> Cash {
        Cash(
            owner: sender, value: value, type: "P2PKH",
            birthTxId: String(repeating: String(format: "%02x", txidByte), count: 32),
            birthIndex: 0
        )
    }

    func testComposesTextAndEveryPayment() throws {
        let (info, inputs) = try TextCarve.compose(
            sender: sender, text: "hello chain",
            payments: [.init(fid: payee, amount: 10_000), .init(fid: sender, amount: 5_000)],
            cashes: [cash(1_000_000)]
        )
        XCTAssertEqual(info.opReturn, "hello chain")
        XCTAssertEqual(info.outputs?.map(\.owner), [payee, sender])
        XCTAssertEqual(info.outputs?.map(\.value), [10_000, 5_000])
        XCTAssertEqual(info.inputs?.count, 1)
        XCTAssertEqual(inputs.count, 1)
        XCTAssertEqual(info.changeTo, sender)
    }

    /// Free text needs no CoinDays, unlike a FEIP carve: a cash with
    /// none still funds it.
    func testNeedsNoCoinDays() throws {
        let (_, inputs) = try TextCarve.compose(
            sender: sender, text: "no coin days", payments: [], cashes: [cash(10_000)]
        )
        XCTAssertEqual(inputs.count, 1)
    }

    func testRefusesEmptyAndOversizedText() {
        XCTAssertThrowsError(try TextCarve.compose(
            sender: sender, text: "  \n", payments: [], cashes: [cash(10_000)]
        )) { XCTAssertEqual($0 as? TextCarve.Failure, .emptyText) }
        let long = String(repeating: "a", count: TextCarve.maxBytes + 1)
        XCTAssertThrowsError(try TextCarve.compose(
            sender: sender, text: long, payments: [], cashes: [cash(1_000_000)]
        )) { XCTAssertEqual($0 as? TextCarve.Failure, .tooLong(bytes: TextCarve.maxBytes + 1)) }
    }

    func testRefusesABadPayment() {
        XCTAssertThrowsError(try TextCarve.compose(
            sender: sender, text: "x", payments: [.init(fid: "nope", amount: 1)], cashes: [cash(10_000)]
        )) { XCTAssertEqual($0 as? TextCarve.Failure, .badPayment("nope")) }
    }

    func testCopiedDocumentHasNoInputs() {
        let doc = TextCarve.document(sender: sender, text: "t", payments: [.init(fid: payee, amount: 1_000)])
        XCTAssertNil(doc.inputs)
        XCTAssertEqual(doc.opReturn, "t")
        XCTAssertEqual(doc.outputs?.count, 1)
    }

    // MARK: - history

    func testHistoryQueryIsTheSignersNewestFirst() throws {
        let dsl = OpReturnService.fcdsl(signer: sender, after: ["100", "2"], size: 30)
        XCTAssertEqual(dsl["entity"] as? String, "opreturn")
        let terms = (dsl["query"] as? [String: Any])?["terms"] as? [String: Any]
        XCTAssertEqual(terms?["fields"] as? [String], ["signer"])
        XCTAssertEqual(terms?["values"] as? [String], [sender])
        let sort = dsl["sort"] as? [[String: String]]
        XCTAssertEqual(sort?.map { $0["field"] }, ["height", "txIndex"])
        XCTAssertEqual(sort?.map { $0["order"] }, ["desc", "desc"])
        XCTAssertEqual(dsl["after"] as? [String], ["100", "2"])
        XCTAssertEqual(dsl["size"] as? String, "30")
    }

    func testDecodesAnIndexedOpReturn() throws {
        let json = #"[{"id":"ab12","height":2000000,"time":1700000000,"txIndex":3,"opReturn":"hi","signer":"FA","recipient":"FB","cdd":5,"paid":1000}]"#
        let rows = try JSONDecoder().decode([OpReturnRecord].self, from: Data(json.utf8))
        XCTAssertEqual(rows, [OpReturnRecord(
            id: "ab12", height: 2_000_000, time: 1_700_000_000, txIndex: 3,
            opReturn: "hi", signer: "FA", recipient: "FB", cdd: 5, paid: 1000
        )])
    }
}
