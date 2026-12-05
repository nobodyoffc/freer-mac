import XCTest
@testable import FCDomain

/// A payee typed as a CID resolves to its owner's FID; an old CID still does,
/// flagged so the UI warns; a found FID must end with the CID's suffix.
final class PayeeResolverTests: XCTestCase {

    private let fid = "FEk41Kqjar45fLDriztUDTUkdki7mmcjWK"
    private let otherFid = "FHfz2i4KLxCoKJEBAmDgFVJyekcaXQ9j9Y"

    private func freer(_ id: String, cid: String?, used: [String]) throws -> Freer {
        var object: [String: Any] = ["id": id, "usedCids": used]
        if let cid { object["cid"] = cid }
        let data = try JSONSerialization.data(withJSONObject: object)
        return try JSONDecoder().decode(Freer.self, from: data)
    }

    func testCidShape() {
        XCTAssertTrue(PayeeResolver.looksLikeCid("Alice_mcjWK"))
        XCTAssertTrue(PayeeResolver.looksLikeCid("my_name_mcjWK"))
        XCTAssertFalse(PayeeResolver.looksLikeCid("Alice"))
        XCTAssertFalse(PayeeResolver.looksLikeCid("_mcjWK"))
        XCTAssertFalse(PayeeResolver.looksLikeCid("Alice_"))
        XCTAssertFalse(PayeeResolver.looksLikeCid("Alice_m0jWK"), "0 is not Base58")
    }

    func testFidPassesWithoutLookup() async throws {
        let r = try await PayeeResolver.resolve(" \(fid) ") { _ in
            XCTFail("a FID needs no lookup"); return []
        }
        XCTAssertEqual(r, .init(fid: fid, cid: nil, currentCid: nil))
        XCTAssertFalse(r.isOldCid)
    }

    func testCurrentCid() async throws {
        let owner = try freer(fid, cid: "Alice_mcjWK", used: ["Alice_mcjWK"])
        let r = try await PayeeResolver.resolve("Alice_mcjWK") { _ in [owner] }
        XCTAssertEqual(r.fid, fid)
        XCTAssertFalse(r.isOldCid)
    }

    func testOldCidIsFlagged() async throws {
        let owner = try freer(fid, cid: "Bob_mcjWK", used: ["Alice_mcjWK", "Bob_mcjWK"])
        let r = try await PayeeResolver.resolve("Alice_mcjWK") { _ in [owner] }
        XCTAssertEqual(r.fid, fid)
        XCTAssertEqual(r.currentCid, "Bob_mcjWK")
        XCTAssertTrue(r.isOldCid)
    }

    func testSuffixMismatchIsRefused() async {
        let impostor = try? freer(otherFid, cid: "Alice_mcjWK", used: ["Alice_mcjWK"])
        do {
            _ = try await PayeeResolver.resolve("Alice_mcjWK") { _ in [impostor].compactMap { $0 } }
            XCTFail("expected notFound")
        } catch {
            XCTAssertEqual(error as? PayeeResolver.Failure, .notFound("Alice_mcjWK"))
        }
    }

    func testGarbageIsInvalid() async {
        do {
            _ = try await PayeeResolver.resolve("hello") { _ in [] }
            XCTFail("expected invalid")
        } catch {
            XCTAssertEqual(error as? PayeeResolver.Failure, .invalid("hello"))
        }
    }

    // MARK: - known first

    private struct Offline: Error {}

    func testKnownCurrentCidSkipsTheChain() async throws {
        let r = try await PayeeResolver.resolve("Alice_mcjWK",
            known: { _ in .init(fid: self.fid, currentCid: "Alice_mcjWK") },
            lookUp: { _ in XCTFail("no chain lookup for a known current CID"); return [] })
        XCTAssertEqual(r, .init(fid: fid, cid: "Alice_mcjWK", currentCid: "Alice_mcjWK"))
    }

    func testKnownOldCidAsksTheChain() async throws {
        let owner = try freer(fid, cid: "Carol_mcjWK", used: ["Alice_mcjWK", "Bob_mcjWK", "Carol_mcjWK"])
        let r = try await PayeeResolver.resolve("Alice_mcjWK",
            known: { _ in .init(fid: self.fid, currentCid: "Bob_mcjWK") },
            lookUp: { _ in [owner] })
        XCTAssertEqual(r.currentCid, "Carol_mcjWK", "the chain's current CID wins")
        XCTAssertTrue(r.isOldCid)
    }

    func testKnownOwnerAnswersOffline() async throws {
        let r = try await PayeeResolver.resolve("Alice_mcjWK",
            known: { _ in .init(fid: self.fid, currentCid: "Bob_mcjWK") },
            lookUp: { _ in throw Offline() })
        XCTAssertEqual(r.fid, fid)
        XCTAssertTrue(r.isOldCid)
    }

    func testKnownWithWrongSuffixIsIgnored() async {
        do {
            _ = try await PayeeResolver.resolve("Alice_mcjWK",
                known: { _ in .init(fid: self.otherFid, currentCid: "Alice_mcjWK") },
                lookUp: { _ in throw Offline() })
            XCTFail("expected the chain's error")
        } catch {
            XCTAssertTrue(error is Offline)
        }
    }
}
