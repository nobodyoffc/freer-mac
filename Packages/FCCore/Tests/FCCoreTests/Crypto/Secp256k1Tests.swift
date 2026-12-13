import XCTest
@testable import FCCore

final class Secp256k1Tests: XCTestCase {

    func testPublicKeyDerivationMatchesSampleKey() throws {
        let vectors = try TestVectors.load()
        let privkey = Data(fromHex: vectors.sampleKey.privkeyHex)
        let derivedPubkey = try Secp256k1.publicKey(fromPrivateKey: privkey)
        XCTAssertEqual(derivedPubkey.hex, vectors.sampleKey.pubkeyHex)
    }

    /// Verify-parity: every signature the Java generator produced with
    /// freecashj (BouncyCastle + bitcoinj) must verify under our Swift
    /// (libsecp256k1) implementation. This is the only direction that
    /// matters for cross-platform interop.
    ///
    /// Note: byte-exact **sign** parity is *not* tested here — libsecp256k1
    /// and BouncyCastle/bitcoinj both implement RFC 6979 but produce
    /// different deterministic nonces (they disagree on an internal HMAC
    /// input shape). Every signature from either side is a valid RFC 6979
    /// signature, so either verifies the other. Byte-exact parity would
    /// require a specific Swift-side nonce override, which gains nothing
    /// for correctness and locks us to one library.
    func testEcdsaVerifyAcceptsFreecashjVectors() throws {
        let vectors = try TestVectors.load()
        let pubkey = Data(fromHex: vectors.sampleKey.pubkeyHex)
        XCTAssertFalse(vectors.ecdsa.isEmpty)
        for vector in vectors.ecdsa {
            let message = Data(fromHex: vector.messageHex)
            let sigDer = Data(fromHex: vector.signatureDerHex)
            let valid = try Secp256k1.verifyMessage(
                publicKey: pubkey, message: message, signatureDER: sigDer
            )
            XCTAssertTrue(valid, "Java-produced sig must verify in Swift: '\(vector.label)'")
        }
    }

    /// Round-trip: Swift-produced signatures must verify in Swift.
    func testEcdsaSignRoundTrips() throws {
        let vectors = try TestVectors.load()
        let privkey = Data(fromHex: vectors.sampleKey.privkeyHex)
        let pubkey = Data(fromHex: vectors.sampleKey.pubkeyHex)
        for vector in vectors.ecdsa {
            let message = Data(fromHex: vector.messageHex)
            let sig = try Secp256k1.signMessage(privateKey: privkey, message: message)
            let valid = try Secp256k1.verifyMessage(
                publicKey: pubkey, message: message, signatureDER: sig
            )
            XCTAssertTrue(valid, "Swift-signed sig must verify: '\(vector.label)'")
        }
    }

    /// Same key + message must produce the same signature across calls
    /// (RFC 6979 determinism) — catches accidental randomisation.
    func testEcdsaSignIsDeterministic() throws {
        let vectors = try TestVectors.load()
        let privkey = Data(fromHex: vectors.sampleKey.privkeyHex)
        let message = Data("test".utf8)
        let first = try Secp256k1.signMessage(privateKey: privkey, message: message)
        let second = try Secp256k1.signMessage(privateKey: privkey, message: message)
        XCTAssertEqual(first, second)
    }

    func testEcdsaVerifyRejectsTamperedMessage() throws {
        let vectors = try TestVectors.load()
        let pubkey = Data(fromHex: vectors.sampleKey.pubkeyHex)
        let first = vectors.ecdsa[0]
        let sigDer = Data(fromHex: first.signatureDerHex)
        var tampered = Array(Data(fromHex: first.messageHex))
        tampered.append(0x01)
        let valid = try Secp256k1.verifyMessage(
            publicKey: pubkey, message: Data(tampered), signatureDER: sigDer
        )
        XCTAssertFalse(valid)
    }

    func testEcdhMatchesFreecashjVectors() throws {
        let vectors = try TestVectors.load()
        XCTAssertFalse(vectors.ecdh.isEmpty)
        for vector in vectors.ecdh {
            let alicePriv = Data(fromHex: vector.alicePrivkeyHex)
            let bobPriv = Data(fromHex: vector.bobPrivkeyHex)
            let alicePub = Data(fromHex: vector.alicePubkeyHex)
            let bobPub = Data(fromHex: vector.bobPubkeyHex)

            let fromAlice = try Secp256k1.sharedSecretX(privateKey: alicePriv, publicKey: bobPub)
            let fromBob = try Secp256k1.sharedSecretX(privateKey: bobPriv, publicKey: alicePub)

            XCTAssertEqual(fromAlice.hex, vector.sharedXHex, "alice×bob '\(vector.label)'")
            XCTAssertEqual(fromBob.hex, vector.sharedXHex, "bob×alice (symmetry) '\(vector.label)'")
            XCTAssertEqual(fromAlice, fromBob, "ECDH must be symmetric")
        }
    }

    func testRejectsBadPrivateKey() {
        XCTAssertThrowsError(
            try Secp256k1.publicKey(fromPrivateKey: Data(repeating: 0, count: 32))
        )
    }

    func testRejectsBadPublicKey() {
        XCTAssertThrowsError(
            try Secp256k1.verifyMessage(
                publicKey: Data(repeating: 0xff, count: 33),
                message: Data("hi".utf8),
                signatureDER: Data(repeating: 0, count: 70)
            )
        )
    }

    /// Ethereum EIP-1559 signatures from MyCoins' signer for the key 0x11…11:
    /// an ETH transfer (yParity 0) and a USDT transfer (yParity 1). The hash
    /// signed is keccak256 of the unsigned type-2 payload.
    func testRecoverableSignatureMatchesEthereumVectors() throws {
        let privkey = Data(fromHex: String(repeating: "11", count: 32))
        let pubkey = try Secp256k1.publicKey(fromPrivateKey: privkey)
        let vectors: [(unsigned: String, r: String, s: String, yParity: Int)] = [
            ("02ef01078459682f008509502f9000825208945aaeb6053f3e94c9b9a09f33669435e7ef1beaed872bb2c8eabcc00080c0",
             "50992aab431d0bd35563d2af032fee9e0bedab5b427e1640cef80310b3f833c6",
             "38ee8195070c4f5c873737598d6667ffb10065fd020aab793c2231101ea4b5d9", 0),
            ("02f86d01088459682f008509502f900082fde894dac17f958d2ee523a2206206994597c13d831ec780b844a9059cbb"
                + "0000000000000000000000005aaeb6053f3e94c9b9a09f33669435e7ef1beaed"
                + "0000000000000000000000000000000000000000000000000000000000bc4b20c0",
             "9f59f2ff84da8ee24a823295de7c4ff86b553f0ee62129d29b87847eba1f5b49",
             "28736b0747934c21100caa5fa5c43e637842362a9746c399f216eca8fb4c990d", 1),
        ]
        for vector in vectors {
            let hash = Hash.keccak256(Data(fromHex: vector.unsigned))
            let signed = try Secp256k1.signRecoverable(privateKey: privkey, hash: hash)
            XCTAssertEqual(signed.signature.hex, vector.r + vector.s)
            XCTAssertEqual(signed.recoveryId, vector.yParity)
            XCTAssertTrue(try Secp256k1.verifyCompact(publicKey: pubkey, hash: hash, signature: signed.signature))
            var tampered = hash
            tampered[0] ^= 1
            XCTAssertFalse(try Secp256k1.verifyCompact(publicKey: pubkey, hash: tampered, signature: signed.signature))
        }
    }
}
