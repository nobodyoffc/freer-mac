import Foundation
import FCStorage

/// `GAME` messages of a Room that cannot count yet: their key is not here, or
/// this device's copy of the Room does not name their sender (GAME_SPEC §4).
/// Kept as they came, with the DOCK's id and time, until one or the other
/// arrives. Twin of Android's `HeldGames`.
public final class HeldGames: @unchecked Sendable {

    public struct Held: Codable, Sendable {
        public let message: ImMessage
        public let dockId: String
        public let storedAt: Int64
    }

    /// The DOCK checks no membership, so a stranger could post here without end.
    static let maxPerSender = 128, maxPerChat = 512
    /// As long as a slow game's first messages are kept on the DOCK.
    static let keepMs: Int64 = 30 * 24 * 3_600_000

    private let kv: EncryptedKVStore
    /// One retry at a time: the courier and the chat on screen may both ask.
    private let retrying = NSLock()

    public init(kv: EncryptedKVStore) {
        self.kv = kv
    }

    static func namespace(_ chat: GameChat) -> String { "im.gamesHeld.v1.\(chat.key)" }

    private static func key(_ message: ImMessage) -> String { "\(message.senderId ?? "")|\(message.id ?? "")" }

    /// False when it is not kept because there are too many already. Throws
    /// when it could not be stored, so that it stays on the DOCK.
    public func hold(_ held: Held, in chat: GameChat) throws -> Bool {
        let key = Self.key(held.message)
        let kept = try kv.listKeys(namespace: Self.namespace(chat))
        if !kept.contains(key) {
            let sender = (held.message.senderId ?? "") + "|"
            guard kept.count < Self.maxPerChat,
                  kept.filter({ $0.hasPrefix(sender) }).count < Self.maxPerSender else { return false }
        }
        try kv.put(held, namespace: Self.namespace(chat), key: key)
        return true
    }

    /// What is held for a chat, the oldest first.
    public func held(in chat: GameChat) -> [Held] {
        let namespace = Self.namespace(chat)
        return ((try? kv.listKeys(namespace: namespace)) ?? [])
            .compactMap { (try? kv.get(Held.self, namespace: namespace, key: $0)) ?? nil }
            .sorted { ($0.storedAt, $0.dockId) < ($1.storedAt, $1.dockId) }
    }

    /// Offer each held message to `take`, which says whether it is done with.
    /// It is let go only after that: a crash between must not lose it.
    /// Anything too old to matter goes.
    func retry(in chat: GameChat, now: Int64, take: (Held) throws -> Bool) {
        retrying.lock()
        defer { retrying.unlock() }
        for one in held(in: chat) {
            guard now - one.storedAt > Self.keepMs || (try? take(one)) == true else { continue }
            _ = try? kv.write([.delete(namespace: Self.namespace(chat), key: Self.key(one.message))])
        }
    }

    public func forget(_ chat: GameChat) throws {
        let namespace = Self.namespace(chat)
        try kv.write(kv.listKeys(namespace: namespace).map { .delete(namespace: namespace, key: $0) })
    }
}
