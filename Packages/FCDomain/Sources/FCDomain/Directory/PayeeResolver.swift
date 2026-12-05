import Foundation
import FCCore

/// Turns what the user typed as a payee — a FID or a CID — into the FID to pay.
///
/// The port of Android's `RecipientResolver`. A CID is `name_suffix`, the
/// suffix being the end of its owner's FID. It is looked up among every
/// FID's *used* CIDs, so an old CID still finds its owner;
/// ``Resolved/isOldCid`` tells the caller to warn and stop. A found FID that
/// does not end with the suffix is refused.
public enum PayeeResolver {

    public struct Resolved: Sendable, Equatable {
        /// The FID to pay.
        public let fid: String
        /// The CID the user typed, or nil when they typed a FID.
        public let cid: String?
        /// The owner's current CID, or nil when unknown.
        public let currentCid: String?

        public init(fid: String, cid: String?, currentCid: String?) {
            self.fid = fid
            self.cid = cid
            self.currentCid = currentCid
        }

        /// A CID was typed and its owner has since moved to another one.
        public var isOldCid: Bool {
            guard let cid, let currentCid else { return false }
            return cid != currentCid
        }
    }

    public enum Failure: Error, Equatable {
        /// Neither a FID nor shaped like a CID.
        case invalid(String)
        /// No FID has ever used this CID.
        case notFound(String)
    }

    private static let base58 = Set("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")

    /// Any FCH address, "F…" or "3…".
    public static func isFid(_ text: String) -> Bool {
        (try? FchAddress(fid: text, expectedVersionByte: nil)) != nil
    }

    /// Whether `text` has the shape of a CID: a name, '_', and a Base58 suffix.
    public static func looksLikeCid(_ text: String) -> Bool {
        guard let underscore = text.lastIndex(of: "_"), underscore != text.startIndex else { return false }
        let suffix = text[text.index(after: underscore)...]
        return !suffix.isEmpty && suffix.allSatisfy { base58.contains($0) }
    }

    /// A FID, or something worth looking up as a CID.
    public static func isAcceptable(_ text: String) -> Bool {
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        return isFid(t) || looksLikeCid(t)
    }

    /// What the device already knows about a CID: its owner, and the
    /// owner's current CID as last seen.
    public struct Known: Sendable, Equatable {
        public let fid: String
        public let currentCid: String?

        public init(fid: String, currentCid: String?) {
            self.fid = fid
            self.currentCid = currentCid
        }
    }

    /// Resolve `input`. A FID returns at once. A CID is answered from `known`
    /// (Contacts, the ``CidBook``) when that is still the owner's current CID;
    /// otherwise `lookUp` asks the chain for the freers that have ever used it,
    /// and when the chain can't be reached a known owner still answers.
    public static func resolve(
        _ input: String,
        known: (String) -> Known? = { _ in nil },
        lookUp: (String) async throws -> [Freer]
    ) async throws -> Resolved {
        let text = input.trimmingCharacters(in: .whitespacesAndNewlines)
        if isFid(text) { return Resolved(fid: text, cid: nil, currentCid: nil) }
        guard looksLikeCid(text), let underscore = text.lastIndex(of: "_") else {
            throw Failure.invalid(text)
        }
        let suffix = String(text[text.index(after: underscore)...])

        let local = known(text).flatMap { k in
            (k.fid.hasSuffix(suffix) && isFid(k.fid)) ? k : nil
        }
        if let local, local.currentCid == text {
            return Resolved(fid: local.fid, cid: text, currentCid: text)
        }

        let freers: [Freer]
        do {
            freers = try await lookUp(text)
        } catch {
            // A CID never changes hands, so a known owner is still the owner
            if let local { return Resolved(fid: local.fid, cid: text, currentCid: local.currentCid) }
            throw error
        }
        for freer in freers {
            guard let fid = freer.id else { continue }
            let used = freer.usedCids?.contains(text) == true || freer.cid == text
            guard used, fid.hasSuffix(suffix), isFid(fid) else { continue }
            return Resolved(fid: fid, cid: text, currentCid: freer.cid)
        }
        throw Failure.notFound(text)
    }
}

extension DirectoryService {
    /// Resolve a payee typed as a FID or a CID: this directory's ``CidBook``
    /// first, then the chain.
    public func resolvePayee(_ input: String) async throws -> PayeeResolver.Resolved {
        let book = cids
        return try await PayeeResolver.resolve(input, known: { cid in
            book?.owner(ofCid: cid).map { .init(fid: $0, currentCid: book?.currentCid(ofFid: $0)) }
        }, lookUp: { cid in try await freersUsingCid(cid) })
    }
}
