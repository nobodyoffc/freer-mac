import Foundation
import CommonCrypto

/// BIP39 mnemonic phrases: the 12–24 English words other wallets show as a
/// backup, their checksum, and the 64-byte seed BIP32 derives keys from.
///
/// The port of Android's `KeyTools.mnemonicToBytes` / `mnemonicToSeed`.
/// Freer never stores a phrase; it only reads one to port keys in.
public enum Bip39 {

    public enum Failure: Error, Equatable, CustomStringConvertible {
        case empty
        /// A phrase has 12, 15, 18, 21 or 24 words.
        case wordCount(Int)
        case unknownWord(String)
        /// Every word is in the list, but one is wrong or out of order.
        case checksum
        case entropyLength(Int)
        case kdf(Int32)

        public var description: String {
            switch self {
            case .empty: return "Bip39: empty phrase"
            case .wordCount(let n): return "Bip39: \(n) words; a phrase has 12, 15, 18, 21 or 24"
            case .unknownWord(let w): return "Bip39: not a BIP39 word: \(w)"
            case .checksum: return "Bip39: checksum fails"
            case .entropyLength(let n): return "Bip39: entropy must be 16, 20, 24, 28 or 32 bytes, got \(n)"
            case .kdf(let status): return "Bip39: PBKDF2 failed (\(status))"
            }
        }
    }

    private static let wordIndex: [String: Int] =
        Dictionary(uniqueKeysWithValues: englishWords.enumerated().map { ($1, $0) })

    public static func isWord(_ word: String) -> Bool { wordIndex[word] != nil }

    /// The phrase as BIP39 hashes it: NFKD, lower case, words joined by single
    /// spaces. A pasted phrase with a line break or a double space must still
    /// give the wallet's seed.
    public static func normalize(_ mnemonic: String) -> String {
        mnemonic.decomposedStringWithCompatibilityMapping.lowercased()
            .split(whereSeparator: \.isWhitespace)
            .joined(separator: " ")
    }

    /// The entropy a phrase encodes. Reports the first problem in the order a
    /// person would fix them: a word not in the list, the word count, then
    /// the checksum.
    @discardableResult
    public static func entropy(fromMnemonic mnemonic: String) throws -> Data {
        let words = normalize(mnemonic).split(separator: " ").map(String.init)
        guard !words.isEmpty else { throw Failure.empty }
        var indices: [Int] = []
        for word in words {
            guard let index = wordIndex[word] else { throw Failure.unknownWord(word) }
            indices.append(index)
        }
        guard (12 ... 24).contains(words.count), words.count % 3 == 0 else {
            throw Failure.wordCount(words.count)
        }

        var bits: [Bool] = []
        bits.reserveCapacity(words.count * 11)
        for index in indices {
            for shift in (0 ..< 11).reversed() { bits.append((index >> shift) & 1 == 1) }
        }
        // Every 3 words carry 32 bits of entropy and 1 bit of checksum.
        let checksumBits = words.count / 3
        let entropyBits = bits.count - checksumBits

        var entropy = [UInt8](repeating: 0, count: entropyBits / 8)
        for i in 0 ..< entropy.count {
            for b in 0 ..< 8 where bits[i * 8 + b] { entropy[i] |= 0x80 >> b }
        }
        let hash = Array(Hash.sha256(Data(entropy)))
        for i in 0 ..< checksumBits {
            let expected = (hash[i / 8] >> (7 - i % 8)) & 1 == 1
            guard bits[entropyBits + i] == expected else { throw Failure.checksum }
        }
        return Data(entropy)
    }

    /// The phrase for 16, 20, 24, 28 or 32 bytes of entropy.
    public static func mnemonic(fromEntropy entropy: Data) throws -> String {
        guard (16 ... 32).contains(entropy.count), entropy.count % 4 == 0 else {
            throw Failure.entropyLength(entropy.count)
        }
        let bytes = Array(entropy)
        let hash = Array(Hash.sha256(entropy))
        var bits: [Bool] = []
        for byte in bytes {
            for shift in (0 ..< 8).reversed() { bits.append((byte >> shift) & 1 == 1) }
        }
        for i in 0 ..< bytes.count / 4 {
            bits.append((hash[i / 8] >> (7 - i % 8)) & 1 == 1)
        }
        var words: [String] = []
        for w in 0 ..< bits.count / 11 {
            var index = 0
            for b in 0 ..< 11 { index = (index << 1) | (bits[w * 11 + b] ? 1 : 0) }
            words.append(englishWords[index])
        }
        return words.joined(separator: " ")
    }

    /// The 64-byte seed: PBKDF2-HMAC-SHA512, 2048 rounds, salt "mnemonic" +
    /// passphrase. The phrase is not checked here; call
    /// ``entropy(fromMnemonic:)`` first so a typo is caught rather than
    /// opening an empty wallet.
    public static func seed(mnemonic: String, passphrase: String = "") throws -> Data {
        let password = Array(normalize(mnemonic).utf8)
        guard !password.isEmpty else { throw Failure.empty }
        let salt = Array(("mnemonic" + passphrase).decomposedStringWithCompatibilityMapping.utf8)
        var out = [UInt8](repeating: 0, count: 64)
        let status = password.withUnsafeBytes { pw in
            CCKeyDerivationPBKDF(
                CCPBKDFAlgorithm(kCCPBKDF2),
                pw.bindMemory(to: CChar.self).baseAddress, pw.count,
                salt, salt.count,
                CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA512), 2048,
                &out, out.count
            )
        }
        guard status == kCCSuccess else { throw Failure.kdf(status) }
        return Data(out)
    }
}
