import Foundation

/// Getting a group's key to the people who need it.
///
/// **Key traffic is always P2P**, whatever it is about. A team's key
/// cannot travel on the team's own channel, because the whole reason
/// someone needs it is that they cannot read that channel yet; the same
/// argument ``RoomService`` already makes for invitations and removals.
/// The entity the key belongs to therefore rides *inside* the payload
/// (``SymkeyShare``) rather than in the message's routing fields.
///
/// This builds messages and does not send them — the same split
/// ``RoomService`` and ``DeliveryPolicy`` use, so the rules are testable
/// with no network under them. What it builds is **named**
/// (``ImMessage/named()``), because the caller's next move is the
/// outbox and the outbox refuses a message with no id.
public enum KeyExchange {

    /// Push our current key for `entityId` at one member.
    ///
    /// Returns **one message per key held at that version**, and an empty
    /// array when we cannot seal any: either we hold no key at that
    /// version, or we have no public key for the recipient. Both are
    /// ordinary answers — a member whose pubkey has never appeared on
    /// the chain simply has to be reached another way — and neither is
    /// worth failing a whole share round over.
    ///
    /// More than one comes back only in the case
    /// ``SymkeyStore/shareCiphers(for:version:to:)`` describes: two of an
    /// owner's devices minted in the same second, so the version names
    /// two keys and we cannot know which one the asker needs.
    /// `answering` is the id of the request this share replies to.
    ///
    /// **Echoing it is not book-keeping, it is what gets the key
    /// accepted.** FIMP4V3 §5.1 and §5.2 both say the response carries
    /// `requestId` set to the request's id, and a receiver uses it to
    /// tell a key it asked for from one pushed at it unsolicited:
    /// Android keeps the nonces it has outstanding and **discards a
    /// share from a non-owner that matches none of them**. An answer
    /// sent without it was therefore thrown away by every Android
    /// member answering another member — the owner's answers got
    /// through, which is exactly why this went unnoticed.
    public static func share(
        entityId: String,
        version: Int64,
        to fid: String,
        recipientPubkey: Data,
        from senderFid: String,
        symkeys: SymkeyStore,
        answering requestId: String? = nil,
        now: Date = Date()
    ) throws -> [ImMessage] {
        try symkeys.shareCiphers(for: entityId, version: version, to: recipientPubkey)
            .map { cipher in
                var message = ImMessage.symkey(
                    type: .p2p,
                    from: senderFid,
                    to: fid,
                    symkeyData: SymkeyShare.payload(entityId: entityId, cipher: cipher),
                    version: version,
                    now: now
                )
                message.requestId = requestId
                return message.named()
            }
    }

    /// **There is deliberately no "share with everyone" here.**
    ///
    /// A key pushed at a whole membership unasked is an announcement
    /// about which conversation everyone is having, and only an entity's
    /// owner may make one — otherwise a member could mint a key, push it
    /// round, and split the group in two with nothing to say which half
    /// was real. That check needs the entity's record, which this type
    /// does not have and should not learn, so the broadcast lives with
    /// whoever can check: ``TeamKeyService`` for a team and
    /// ``RoomService`` for a room. What is left here is the envelope and
    /// the two things any member may legitimately do — answer a request
    /// (``share(entityId:version:to:recipientPubkey:from:symkeys:now:)``,
    /// which ``SignalRouter`` calls) and ask one.

    /// Ask someone for keys to `entityId` — FIMP4V3 §5.1, FIMP2V3 §5.2.
    ///
    /// **Naming the versions is the whole point of asking.** No versions
    /// means "whatever you have now", which a responder answers with its
    /// current key — useless to a member missing an *old* version, since
    /// the current one is usually the one they already hold. Several are
    /// one request, not one each: the batch costs one message on the
    /// responder's DOCK instead of a burst their cooldown is entitled to
    /// throttle. `SYMKEY_HISTORY` is never sent (§5.2); the list rides a
    /// plain `SYMKEY`.
    public static func request(
        entityId: String,
        versions: [Int64] = [],
        from senderFid: String,
        to fid: String,
        now: Date = Date()
    ) -> ImMessage {
        ImMessage.request(
            type: .p2p, from: senderFid, to: fid,
            requestType: .symkey,
            data: SymkeyShare.request(entityId: entityId, versions: versions),
            now: now
        ).namedAsking()
    }

    /// Ask someone for a room's details — its name, its membership and
    /// the key, in one answer.
    ///
    /// Asking the **owner** is what repairs a stale membership, since
    /// only their answer may rewrite who is in the room; any member's
    /// answer still carries the key, which is usually the part that was
    /// actually missing.
    public static func roomInfoRequest(
        roomId: String,
        from senderFid: String,
        to fid: String,
        now: Date = Date()
    ) -> ImMessage {
        ImMessage.request(
            type: .p2p, from: senderFid, to: fid,
            requestType: .roomInfo, data: roomId, now: now
        ).namedAsking()
    }

    /// Ask several people the same question, one request each.
    ///
    /// **Our own FID is a legitimate target.** An identity is not a
    /// device: a second device signed in as this FID holds none of the
    /// group keys, and the only holder may be the first — reached by
    /// addressing a request to the FID we share. Skipping it is fatal
    /// precisely for the case with nobody else to ask, a reinstalled
    /// owner. Duplicates are dropped: the same FID twice would pay for
    /// the same question twice.
    public static func requests(
        entityId: String,
        kind: RequestType,
        versions: [Int64] = [],
        from senderFid: String,
        to fids: [String],
        now: Date = Date()
    ) -> [ImMessage] {
        var seen = Set<String>()
        return fids.compactMap { fid in
            guard !fid.isEmpty, seen.insert(fid).inserted else { return nil }
            switch kind {
            case .symkey:
                return request(entityId: entityId, versions: versions, from: senderFid, to: fid, now: now)
            case .roomInfo:
                return roomInfoRequest(roomId: entityId, from: senderFid, to: fid, now: now)
            default:
                return nil
            }
        }
    }
}
