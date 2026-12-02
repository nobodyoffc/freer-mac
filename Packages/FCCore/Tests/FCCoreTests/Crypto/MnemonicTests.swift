import XCTest
@testable import FCCore

/// BIP39 / BIP32 / BIP44-49-84 against published vectors, the same ones
/// Android's `MnemonicTest` pins, so a key ported from another wallet's
/// phrase is the key that wallet holds on every client.
final class MnemonicTests: XCTestCase {

    static let about =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

    private func pubkey(_ path: String, _ mnemonic: String = about) throws -> Data {
        let seed = try Bip39.seed(mnemonic: mnemonic)
        let prikey = try Bip32.privateKey(seed: seed, path: try Bip32.parsePath(path))
        return try Secp256k1.publicKey(fromPrivateKey: prikey)
    }

    func testWordList() {
        XCTAssertEqual(Bip39.englishWords.count, 2048)
        XCTAssertEqual(Set(Bip39.englishWords).count, 2048)
        XCTAssertEqual(Bip39.englishWords.first, "abandon")
        XCTAssertEqual(Bip39.englishWords.last, "zoo")
    }

    func testSeedMatchesBip39Vector() throws {
        XCTAssertEqual(
            Hex.encode(try Bip39.seed(mnemonic: Self.about, passphrase: "TREZOR")),
            "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"
        )
    }

    func testMessyWhitespaceAndCaseGiveTheSameSeed() throws {
        let messy = "  Abandon abandon\nabandon  abandon abandon abandon abandon abandon abandon abandon abandon ABOUT \n"
        XCTAssertEqual(Bip39.normalize(messy), Self.about)
        XCTAssertEqual(try Bip39.seed(mnemonic: messy, passphrase: "x"),
                       try Bip39.seed(mnemonic: Self.about, passphrase: "x"))
    }

    func testChecksumWordsAndCountAreChecked() throws {
        XCTAssertEqual(try Bip39.entropy(fromMnemonic: Self.about), Data(count: 16))
        XCTAssertThrowsError(try Bip39.entropy(fromMnemonic: Self.about.replacingOccurrences(of: "about", with: "abandon"))) {
            XCTAssertEqual($0 as? Bip39.Failure, .checksum)
        }
        XCTAssertThrowsError(try Bip39.entropy(fromMnemonic: Self.about.replacingOccurrences(of: "about", with: "aboutt"))) {
            XCTAssertEqual($0 as? Bip39.Failure, .unknownWord("aboutt"))
        }
        XCTAssertThrowsError(try Bip39.entropy(fromMnemonic: "abandon abandon about")) {
            XCTAssertEqual($0 as? Bip39.Failure, .wordCount(3))
        }
    }

    func testAllLengthsRoundTrip() throws {
        for length in stride(from: 16, through: 32, by: 4) {
            let entropy = Data((0 ..< length).map { UInt8(truncatingIfNeeded: $0 * 37 + length) })
            let mnemonic = try Bip39.mnemonic(fromEntropy: entropy)
            XCTAssertEqual(mnemonic.split(separator: " ").count, length * 3 / 4)
            XCTAssertEqual(try Bip39.entropy(fromMnemonic: mnemonic), entropy)
        }
        // BIP39 vector: 24 words of 0x00 entropy
        XCTAssertEqual(try Bip39.mnemonic(fromEntropy: Data(count: 32)),
                       Array(repeating: "abandon", count: 23).joined(separator: " ") + " art")
    }

    func testBitcoinAddresses() throws {
        XCTAssertEqual(ChainAddresses.btcP2pkh(pubkey33: try pubkey("m/44'/0'/0'/0/0")),
                       "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA")
        XCTAssertEqual(ChainAddresses.btcP2shP2wpkh(pubkey33: try pubkey("m/49'/0'/0'/0/0")),
                       "37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf")
        // The BIP84 spec's own vector
        XCTAssertEqual(try ChainAddresses.btcP2wpkh(pubkey33: try pubkey("m/84'/0'/0'/0/0")),
                       "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu")
    }

    func testOtherChainAddresses() throws {
        XCTAssertEqual(try ChainAddresses.eth(pubkey33: try pubkey("m/44'/60'/0'/0/0")),
                       "0x9858EfFD232B4033E47d90003D41EC34EcaEda94")
        XCTAssertEqual(ChainAddresses.doge(pubkey33: try pubkey("m/44'/3'/0'/0/0")),
                       "DBus3bamQjgJULBJtYXpEzDWQRwF5iwxgC")
        XCTAssertEqual(ChainAddresses.ltc(pubkey33: try pubkey("m/44'/2'/0'/0/0")),
                       "LUWPbpM43E2p7ZSh8cyTBEkvpHmr3cB8Ez")
        XCTAssertEqual(try ChainAddresses.trx(pubkey33: try pubkey("m/44'/195'/0'/0/0")),
                       "TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH")
        // EIP-55 spec vector
        XCTAssertEqual(ChainAddresses.eip55("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"),
                       "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")
    }

    func testPathsParseFormatAndTemplate() throws {
        let path = try Bip32.parsePath("m/44'/0h/7H/0/12")
        XCTAssertEqual(path, [0x8000_002C, 0x8000_0000, 0x8000_0007, 0, 12])
        XCTAssertEqual(Bip32.format(path), "m/44'/0'/7'/0/12")
        XCTAssertEqual(try Bip32.parsePath("m"), [])
        XCTAssertEqual(try Bip32.parsePath("m/44’/0′/0'"), [0x8000_002C, 0x8000_0000, 0x8000_0000])
        for bad in ["44'/0'", "m/44'//0", "m/2147483648", "m/-1", "m/１"] {
            XCTAssertThrowsError(try Bip32.parsePath(bad), bad)
        }
        XCTAssertEqual(Bip32.format(try Bip32.path(template: "m/44'/0'/0'/0/i", index: 5)), "m/44'/0'/0'/0/5")
        XCTAssertEqual(Bip32.format(try Bip32.path(template: "m/44'/60'/i'/0/0", index: 3)), "m/44'/60'/3'/0/0")
        XCTAssertEqual(Bip32.format(try Bip32.path(template: "m/0'/0", index: 9)), "m/0'/0/9")
        XCTAssertThrowsError(try Bip32.path(template: "m/i/i", index: 1))
    }
}
