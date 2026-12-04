import Foundation
import CryptoKit
import FCDomain

/// Remembers which main FIDs were opened most recently, so the chooser
/// can put the last one at the top. Android keeps the same record
/// (`RecentMainFids.java`) but puts that FID at the bottom, under the thumb.
///
/// The list of identities lives in the password-locked Configure. This
/// record is in UserDefaults, readable without the password, so it holds
/// only SHA-256 hashes of the FIDs, never the FIDs themselves.
enum RecentMainFids {
    private static let key = "recentMainFids"   // hashes, most recent first
    private static let max = 50

    /// Records that `fid` was just opened as the main FID.
    static func touch(_ fid: String) {
        guard !fid.isEmpty else { return }
        let h = hash(fid)
        var order = load()
        order.removeAll { $0 == h }
        order.insert(h, at: 0)
        UserDefaults.standard.set(Array(order.prefix(max)), forKey: key)
    }

    /// The chooser's order: opened identities most recent first, then
    /// the never-opened ones by FID so the order stays put.
    static func sortedForChooser(_ mains: [KeyInfo]) -> [KeyInfo] {
        let order = load()
        let rank = Dictionary(uniqueKeysWithValues: order.enumerated().map { ($1, $0) })
        return mains
            .map { (info: $0, rank: rank[hash($0.fid)]) }
            .sorted { a, b in
                switch (a.rank, b.rank) {
                case let (ra?, rb?): return ra < rb
                case (.some, nil): return true
                case (nil, .some): return false
                case (nil, nil): return a.info.fid < b.info.fid
                }
            }
            .map(\.info)
    }

    /// Whether `fid` has been opened before. The record is shared by
    /// every vault, so the latest FID overall may sit in another one;
    /// the chooser asks this of its own top row instead.
    static func wasOpened(_ fid: String) -> Bool {
        load().contains(hash(fid))
    }

    private static func load() -> [String] {
        UserDefaults.standard.stringArray(forKey: key) ?? []
    }

    /// Same salt as Android, so the two records read alike.
    private static func hash(_ fid: String) -> String {
        SHA256.hash(data: Data("freer-recent-main:\(fid)".utf8))
            .map { String(format: "%02x", $0) }
            .joined()
    }
}
