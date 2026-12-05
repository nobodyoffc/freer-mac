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

    /// Resolve `input`. A FID returns at once; a CID is passed to `lookUp`,
    /// which answers the freers that have ever used it.
    public static func resolve(
        _ input: String,
        lookUp: (String) async throws -> [Freer]
    ) async throws -> Resolved {
        let text = input.trimmingCharacters(in: .whitespacesAndNewlines)
        if isFid(text) { return Resolved(fid: text, cid: nil, currentCid: nil) }
        guard looksLikeCid(text), let underscore = text.lastIndex(of: "_") else {
            throw Failure.invalid(text)
        }
        let suffix = String(text[text.index(after: underscore)...])
        for freer in try await lookUp(text) {
            guard let fid = freer.id else { continue }
            let used = freer.usedCids?.contains(text) == true || freer.cid == text
            guard used, fid.hasSuffix(suffix), isFid(fid) else { continue }
            return Resolved(fid: fid, cid: text, currentCid: freer.cid)
        }
        throw Failure.notFound(text)
    }
}

extension DirectoryService {
    /// Resolve a payee typed as a FID or a CID against the chain.
    public func resolvePayee(_ input: String) async throws -> PayeeResolver.Resolved {
        try await PayeeResolver.resolve(input) { cid in try await freersUsingCid(cid) }
    }
}
