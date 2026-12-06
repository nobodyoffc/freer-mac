import XCTest
@testable import FCDomain
import FCCore

/// A raw Bitcore ECIES encbuf, base64, with no FC bundle prefix — what the
/// Decrypt tool must accept like Android's. The key was published on chain
/// for testing.
final class BitcoreCipherTests: XCTestCase {
    let cipher = "AjQ321DsRxzknCSTXXwv03kEtdf5foM6J26GgqZzCFCQV5+m2Z93aX5k6oJypc1JnEroQUfuSmZPW74iluhxt3OZdmpnCF8JDJsJW2CDacPBFE/ufnGsP3U+YfhBLWSGGg=="
    let wif = "L2bHRej6Fxxipvb4TiR5bu1rkT3tRp8yWEsUy4R1Zb8VMm2x7sd8"

    func testDecryptsWithWif() throws {
        XCTAssertEqual(try TextCipher.keyNeeded(for: cipher), .privkey)
        let privkey = try WifPrivkey.privkey32(from: wif)
        let plain = try AsyOneWayCipher.decrypt(cipherString: cipher, privkey: privkey)
        XCTAssertEqual(String(data: plain, encoding: .utf8), "hello")
    }

    func testWrongKeyFailsTheMac() throws {
        var privkey = try WifPrivkey.privkey32(from: wif)
        privkey[31] ^= 1
        XCTAssertThrowsError(try AsyOneWayCipher.decrypt(cipherString: cipher, privkey: privkey))
    }

    func testTamperedCipherFails() throws {
        var bytes = Data(base64Encoded: cipher)!
        bytes[50] ^= 1
        let privkey = try WifPrivkey.privkey32(from: wif)
        XCTAssertThrowsError(try AsyOneWayCipher.decrypt(cipherString: bytes.base64EncodedString(), privkey: privkey))
    }

    func testBase64SymkeyBundleRoutesToSymkey() throws {
        let symkey = Data(repeating: 7, count: 32)
        let bundle = try CryptoBundle.sealSymkey(plaintext: Data("hi".utf8), symkey: symkey)
        let s = bundle.base64EncodedString()
        XCTAssertEqual(try TextCipher.keyNeeded(for: s), .symkey)
        XCTAssertEqual(try TextCipher.decrypt(cipherString: s, symkey: symkey), Data("hi".utf8))
    }

    func testBase64PasswordBundleRoutesToPassword() throws {
        let bundle = try CryptoBundle.sealPassword(plaintext: Data("pw".utf8), password: Data("secret".utf8))
        let s = bundle.base64EncodedString()
        XCTAssertEqual(try TextCipher.keyNeeded(for: s), .password)
        XCTAssertEqual(try TextCipher.decrypt(cipherString: s, password: Data("secret".utf8)), Data("pw".utf8))
    }
}
