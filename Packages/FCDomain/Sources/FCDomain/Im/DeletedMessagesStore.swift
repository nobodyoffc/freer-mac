import Foundation
import FCStorage

/// Messages deleted on this device only ("Delete for Me"), by conversation
/// and id.
///
/// Deleting the row is not enough on its own. ``SeenMessagesStore`` turns
/// away a DOCK re-delivery, but two other ways in only ask whether the
/// thread already *holds* the id: the echo of our own group message, which
/// was never marked seen when it went out, and a history share, which
/// files every line the thread lacks. Either would bring a deleted message
/// back. This is what they ask instead.
///
/// Only the id is kept, never the words.
public struct DeletedMessagesStore {

    public static let namespace = "im.deleted.v1"

    struct Deleted: Codable {
        let at: Int64
    }

    private let inner: TypedStore<Deleted>

    public init(kv: EncryptedKVStore) {
        self.inner = TypedStore(kv: kv, namespace: Self.namespace)
    }

    static func key(conversationId: String, id: String) -> String { "\(conversationId)|\(id)" }

    public func contains(_ id: String, in conversationId: String) throws -> Bool {
        try inner.exists(Self.key(conversationId: conversationId, id: id))
    }

    public func mark(_ id: String, in conversationId: String, now: Date = Date()) throws {
        try inner.put(Deleted(at: Int64(now.timeIntervalSince1970 * 1000)),
                      key: Self.key(conversationId: conversationId, id: id))
    }
}
