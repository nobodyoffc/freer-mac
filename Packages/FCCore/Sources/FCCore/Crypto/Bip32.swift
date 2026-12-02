import Foundation
import CryptoKit
import BigInt

/// BIP32 private-key derivation from a BIP39 seed along a path such as
/// `m/44'/0'/0'/0/5`. The port of Android's `KeyTools.bip32PrikeyFromSeed`
/// and `parseBip32Path`.
public enum Bip32 {

    public static let hardened: UInt32 = 0x8000_0000

    public enum Failure: Error, Equatable, CustomStringConvertible {
        case badPath(String)
        /// BIP32: the tweak is at or above n, or the child is zero. Odds are
        /// about 1 in 2^127; the wallet that made the phrase skips the index.
        case invalidChild

        public var description: String {
            switch self {
            case .badPath(let why): return "Bip32: bad path: \(why)"
            case .invalidChild: return "Bip32: invalid child key; use the next index"
            }
        }
    }

    private static let curveOrder = BigUInt(
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", radix: 16
    )!

    /// The 32-byte private key at `path` under a BIP39 seed.
    public static func privateKey(seed: Data, path: [UInt32]) throws -> Data {
        var i = hmacSha512(key: Data("Bitcoin seed".utf8), data: seed)
        var key = Data(i.prefix(32))
        var chainCode = Data(i.suffix(32))
        let master = BigUInt(key)
        guard master > 0, master < curveOrder else { throw Failure.invalidChild }

        for index in path {
            var data = Data()
            if index & hardened != 0 {
                data.append(0)
                data.append(key)
            } else {
                data.append(try Secp256k1.publicKey(fromPrivateKey: key))
            }
            data.append(contentsOf: [
                UInt8(index >> 24), UInt8((index >> 16) & 0xff),
                UInt8((index >> 8) & 0xff), UInt8(index & 0xff),
            ])
            i = hmacSha512(key: chainCode, data: data)
            let tweak = BigUInt(Data(i.prefix(32)))
            guard tweak < curveOrder else { throw Failure.invalidChild }
            let child = (tweak + BigUInt(key)) % curveOrder
            guard child != 0 else { throw Failure.invalidChild }
            key = pad32(child.serialize())
            chainCode = Data(i.suffix(32))
        }
        return key
    }

    /// Parses `m/44'/0'/0'/0/5`; `h` or `H` also mark a hardened level, as
    /// do the curly ’ and ′ a phone keyboard's smart punctuation types for '.
    /// A bare `m` is the master key.
    public static func parsePath(_ text: String) throws -> [UInt32] {
        let path = plain(text)
        if path == "m" || path == "M" { return [] }
        guard path.hasPrefix("m/") || path.hasPrefix("M/") else {
            throw Failure.badPath("must start with m/")
        }
        return try path.dropFirst(2).split(separator: "/", omittingEmptySubsequences: false).map { level in
            var digits = Substring(level)
            let isHardened = digits.hasSuffix("'") || digits.hasSuffix("h") || digits.hasSuffix("H")
            if isHardened { digits = digits.dropLast() }
            guard !digits.isEmpty, digits.count <= 10, digits.allSatisfy(\.isASCII), digits.allSatisfy(\.isNumber),
                  let value = UInt64(digits), value < UInt64(hardened)
            else { throw Failure.badPath(String(level)) }
            return isHardened ? UInt32(value) | hardened : UInt32(value)
        }
    }

    /// The text form of a path, hardened levels marked with an apostrophe.
    public static func format(_ path: [UInt32]) -> String {
        (["m"] + path.map { index in
            index & hardened != 0 ? "\(index & ~hardened)'" : "\(index)"
        }).joined(separator: "/")
    }

    /// The path for an address index: the template's `i` level becomes the
    /// index, so `m/44'/60'/i'/0/0` (Ledger Live) works as well as the usual
    /// `m/44'/0'/0'/0/i`. A template without one gets the index appended.
    public static func path(template: String, index: UInt32) throws -> [UInt32] {
        let text = plain(template)
        var levels = text.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        var found = false
        for n in levels.indices.dropFirst() where ["i", "i'", "ih", "iH"].contains(levels[n]) {
            guard !found else { throw Failure.badPath("only one i level") }
            levels[n] = "\(index)" + levels[n].dropFirst()
            found = true
        }
        return try parsePath(found ? levels.joined(separator: "/") : text + "/\(index)")
    }

    private static func plain(_ text: String) -> String {
        String(text.filter { !$0.isWhitespace }.map { $0 == "’" || $0 == "′" ? "'" : $0 })
    }

    private static func hmacSha512(key: Data, data: Data) -> Data {
        Data(HMAC<SHA512>.authenticationCode(for: data, using: SymmetricKey(data: key)))
    }

    private static func pad32(_ bytes: Data) -> Data {
        bytes.count >= 32 ? Data(bytes.suffix(32)) : Data(count: 32 - bytes.count) + bytes
    }
}
