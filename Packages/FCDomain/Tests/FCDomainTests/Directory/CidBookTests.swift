import XCTest
import FCCore
import FCTransport
@testable import FCDomain

/// The CID book keeps owners forever, the current CID as last seen, never a
/// CID whose suffix doesn't match its FID, and survives a reopen.
final class CidBookTests: XCTestCase {

    private let fid = "FEk41Kqjar45fLDriztUDTUkdki7mmcjWK"
    private let otherFid = "FHfz2i4KLxCoKJEBAmDgFVJyekcaXQ9j9Y"

    func testLearnsCurrentAndOldCids() {
        let book = CidBook(store: nil)
        book.learn(fid: fid, cid: "Bob_mcjWK", usedCids: ["Alice_mcjWK", "Bob_mcjWK"])
        XCTAssertEqual(book.owner(ofCid: "Alice_mcjWK"), fid)
        XCTAssertEqual(book.owner(ofCid: "Bob_mcjWK"), fid)
        XCTAssertEqual(book.currentCid(ofFid: fid), "Bob_mcjWK")
    }

    func testRefusesSuffixMismatch() {
        let book = CidBook(store: nil)
        book.learn(fid: otherFid, cid: "Alice_mcjWK")
        XCTAssertNil(book.owner(ofCid: "Alice_mcjWK"))
    }

    func testTrimsOldest() {
        let book = CidBook(store: nil)
        for i in 0...CidBook.maxEntries {
            book.learn(fid: fid, cid: "n\(i)_mcjWK")
        }
        XCTAssertNil(book.owner(ofCid: "n0_mcjWK"))
        XCTAssertEqual(book.owner(ofCid: "n\(CidBook.maxEntries)_mcjWK"), fid)
    }

    func testSurvivesReopen() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("CidBookTests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let mgr = try ConfigureManager(baseDirectory: dir)
        let configure = try mgr.createConfigure(password: Data("pwd".utf8), kdfKind: .legacySha256)
        let info = try configure.addMain(privkey: Data(repeating: 0xA1, count: 32), label: "A")
        let session = try configure.unlockMain(fid: info.fid, fapi: MockFapiClient())

        session.cidBook.learn(fid: fid, cid: "Alice_mcjWK")
        let reopened = CidBook(store: TypedStore(kv: session.storage, namespace: CidBook.namespace))
        XCTAssertEqual(reopened.owner(ofCid: "Alice_mcjWK"), fid)
        XCTAssertEqual(reopened.currentCid(ofFid: fid), "Alice_mcjWK")
        withExtendedLifetime(mgr) {}
    }
}
