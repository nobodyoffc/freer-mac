import Foundation

/// The addresses another wallet would have shown for a key, so a user
/// porting keys from a mnemonic can recognise theirs. Unlike
/// ``ChainAddresses/fromPubkey(_:)`` these cover each Bitcoin address type,
/// and ETH comes in the EIP-55 mixed case wallets display.
extension ChainAddresses {

    /// BIP44 legacy P2PKH, `1…`.
    public static func btcP2pkh(pubkey33: Data) -> String {
        base58Address(hash160: Hash.hash160(pubkey33), version: btcVersionByte)
    }

    /// BIP49 nested SegWit P2SH-P2WPKH, `3…`: the script hash of
    /// `OP_0 <hash160(pubkey)>`.
    public static func btcP2shP2wpkh(pubkey33: Data) -> String {
        let redeemScript = Data([0x00, 0x14]) + Hash.hash160(pubkey33)
        return base58Address(hash160: Hash.hash160(redeemScript), version: FchAddress.p2shVersionByte)
    }

    /// BIP84 native SegWit P2WPKH, `bc1q…`.
    public static func btcP2wpkh(pubkey33: Data) throws -> String {
        try Bech32.segwitAddress(hash160: Hash.hash160(pubkey33))
    }

    public static func ltc(pubkey33: Data) -> String {
        base58Address(hash160: Hash.hash160(pubkey33), version: ltcVersionByte)
    }

    public static func doge(pubkey33: Data) -> String {
        base58Address(hash160: Hash.hash160(pubkey33), version: dogeVersionByte)
    }

    /// Ethereum, EIP-55 checksummed.
    public static func eth(pubkey33: Data) throws -> String {
        eip55(try ethAddress(pubkey33: Hex.encode(pubkey33)))
    }

    public static func trx(pubkey33: Data) throws -> String {
        try trxAddress(pubkey33: Hex.encode(pubkey33))
    }

    /// EIP-55: a hex letter is upper case where the keccak256 of the
    /// lower-case address has a nibble of 8 or more.
    public static func eip55(_ address: String) -> String {
        let hex = (address.hasPrefix("0x") || address.hasPrefix("0X") ? String(address.dropFirst(2)) : address)
            .lowercased()
        let hash = Array(Hash.keccak256(Data(hex.utf8)))
        var out = "0x"
        for (i, c) in hex.enumerated() {
            let nibble = (hash[i / 2] >> (i % 2 == 0 ? 4 : 0)) & 0x0f
            out.append(nibble >= 8 ? Character(c.uppercased()) : c)
        }
        return out
    }
}
