import Foundation

/// What this identity has learned about CIDs: which FID owns each one, and
/// each FID's current CID. The counterpart of Android's `CidFidManager`.
///
/// **An owner is forever, "current" is not.** The parser refuses a CID that
/// any other FID has ever held, so a CID never changes hands: a remembered
/// owner is as good as the chain's answer, and safe to pay. Which CID a FID
/// uses *now* can change, so ``currentCid(ofFid:)`` may be stale. "Nobody
/// owns this CID" is never remembered — someone may register it tomorrow.
///
/// Fed by ``DirectoryService`` from every freer record it decodes. Kept in
/// the identity's encrypted store, not beside it: the book lists who this
/// identity has looked up.
public final class CidBook: @unchecked Sendable {

    public static let namespace = "cidBook"
    public static let maxEntries = 2_000
    private static let rowKey = "book"

    public struct Snapshot: Codable, Equatable, Sendable {
        /// CID → owner FID, current and old CIDs alike.
        public var owners: [String: String] = [:]
        /// FID → its current CID.
        public var current: [String: String] = [:]
        /// CIDs oldest first, for trimming to ``CidBook/maxEntries``.
        public var order: [String] = []
    }

    private let lock = NSLock()
    private let store: TypedStore<Snapshot>?
    private var book: Snapshot

    public init(store: TypedStore<Snapshot>?) {
        self.store = store
        self.book = ((try? store?.get(Self.rowKey)) ?? nil) ?? Snapshot()
    }

    // MARK: - reading

    /// The FID that owns `cid`, if learned. Never one whose FID does not end
    /// with the CID's suffix.
    public func owner(ofCid cid: String) -> String? {
        lock.withLock { book.owners[cid] }
    }

    /// The CID `fid` was last seen using.
    public func currentCid(ofFid fid: String) -> String? {
        lock.withLock { book.current[fid] }
    }

    // MARK: - learning

    /// Learn from freer records: each one's current CID and every CID it has used.
    public func learn<S: Sequence>(_ freers: S) where S.Element == Freer {
        learn(freers.compactMap { f in f.id.map { (fid: $0, cid: f.cid, used: f.usedCids ?? []) } })
    }

    /// Learn one FID's current CID (nil if unknown) and the CIDs it has used.
    public func learn(fid: String, cid: String?, usedCids: [String] = []) {
        learn([(fid: fid, cid: cid, used: usedCids)])
    }

    private func learn(_ records: [(fid: String, cid: String?, used: [String])]) {
        let changed: Snapshot? = lock.withLock {
            var b = book
            for r in records where !r.fid.isEmpty {
                var cids = r.used
                if let cid = r.cid, !cid.isEmpty {
                    cids.append(cid)
                    b.current[r.fid] = cid
                }
                for cid in cids where Self.owns(fid: r.fid, cid: cid) && b.owners[cid] != r.fid {
                    if b.owners[cid] == nil { b.order.append(cid) }
                    b.owners[cid] = r.fid
                }
            }
            if b.order.count > Self.maxEntries {
                let dropped = b.order.prefix(b.order.count - Self.maxEntries)
                b.order.removeFirst(dropped.count)
                for cid in dropped {
                    if let fid = b.owners.removeValue(forKey: cid), b.current[fid] == cid {
                        b.current[fid] = nil
                    }
                }
            }
            guard b != book else { return nil }
            book = b
            return b
        }
        if let changed { try? store?.put(changed, key: Self.rowKey) }
    }

    /// A CID's suffix is the end of its owner's FID.
    static func owns(fid: String, cid: String) -> Bool {
        guard let underscore = cid.lastIndex(of: "_"), underscore != cid.startIndex else { return false }
        let suffix = cid[cid.index(after: underscore)...]
        return !suffix.isEmpty && fid.hasSuffix(suffix)
    }
}
