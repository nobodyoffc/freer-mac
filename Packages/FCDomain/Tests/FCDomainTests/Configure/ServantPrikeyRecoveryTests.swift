import XCTest
import FCCore
@testable import FCDomain

/// Reading a servant's master declaration back from its raw OP_RETURN, the
/// path ``DirectoryService/masterDeclaration(servant:master:timeoutMs:)``
/// falls back to when freer_history has no record of it.
final class ServantPrikeyRecoveryTests: XCTestCase {

    /// FRcQGc…'s declaration as it sits on chain (height 3,446,114).
    private let onChain = "{\"data\":{\"cipherPriKey\":\"{\\\"alg\\\":\\\"EccK1AesGcm256@No1_NrC7\\\",\\\"cipher\\\":\\\"UJL4A/KAvHxiQNVnvIxBgpIYB86cnLMCHrojskyYtNdT8s/GGpDPAhSsmNTz7w3r\\\",\\\"iv\\\":\\\"14af05fa7c1abff4ff33acbc\\\",\\\"pubkeyA\\\":\\\"03cca4c79bf5349914d6c43e29f28fe38fb8bfdbcafb8fcc63fe0589848cd2c9ce\\\",\\\"type\\\":\\\"AsyOneWay\\\"}\",\"master\":\"FQ8KKsMFYXkmNPDVauEMWFBnd7yfhiqqN8\",\"promise\":\"The master owns all my rights.\"},\"name\":\"Master\",\"sn\":\"6\",\"type\":\"FEIP\",\"ver\":\"1\"}"

    func testReadsTheOnChainDeclaration() throws {
        let data = try XCTUnwrap(DirectoryService.masterOp(in: onChain))
        XCTAssertEqual(data["master"] as? String, "FQ8KKsMFYXkmNPDVauEMWFBnd7yfhiqqN8")
        XCTAssertTrue((data["cipherPriKey"] as? String)?.contains("AsyOneWay") == true)
    }

    func testRefusesWhatIsNotAMasterDeclaration() {
        XCTAssertNil(DirectoryService.masterOp(in: nil))
        XCTAssertNil(DirectoryService.masterOp(in: "Master, but not JSON"))
        XCTAssertNil(DirectoryService.masterOp(in: onChain.replacingOccurrences(of: "\"sn\":\"6\"", with: "\"sn\":\"3\"")))
        XCTAssertNil(DirectoryService.masterOp(in: onChain.replacingOccurrences(of: "The master owns all my rights.", with: "Nothing.")))
        XCTAssertNil(DirectoryService.masterOp(in: onChain.replacingOccurrences(of: "\"type\":\"FEIP\"", with: "\"type\":\"FBBP\"")))
    }

    /// What the carve encrypts is what recovery decrypts: the servant's raw
    /// 32-byte prikey, AsyOneWay to the master's pubkey.
    func testCarvedCipherDecryptsToTheServantKey() throws {
        let masterPrikey = Data((1...32).map { UInt8($0) })
        let servantPrikey = Data((1...32).map { UInt8(64 - $0) })
        let masterPubkey = try Secp256k1.publicKey(fromPrivateKey: masterPrikey)
        let cipher = try AsyOneWayCipher.encrypt(plaintext: servantPrikey, toPubkey: masterPubkey)
        let opJson = try MasterFeip.setOp(master: "FQ8KKsMFYXkmNPDVauEMWFBnd7yfhiqqN8", cipherPriKey: cipher)
        let data = try XCTUnwrap(DirectoryService.masterOp(in: MasterFeip.envelope(opJson: opJson)))
        let back = try AsyOneWayCipher.decrypt(cipherString: try XCTUnwrap(data["cipherPriKey"] as? String),
                                               privkey: masterPrikey)
        XCTAssertEqual(back, servantPrikey)
    }
}
