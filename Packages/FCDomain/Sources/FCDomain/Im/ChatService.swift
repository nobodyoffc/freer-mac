import Foundation
import FCCore

/// Sending and receiving a message, with everything that has to happen
/// around it: sealing it the way its conversation requires, filing it in
/// the transcript, updating the thread summary, and — on the way out —
/// putting it in the outbox.
///
/// This is the seam the chat pane calls and the seam 9.2.4b's transport
/// will call, and it is deliberately the *same* seam. A message that
/// arrives over FUDP and a message the user just typed differ only in
/// direction; everything else about how they are stored, counted and
/// displayed is the same, and writing that twice is how the two drift
/// apart.
///
/// **Sealing is decided by the conversation, not by the caller.** P2P
/// goes AsyTwoWay so the sender can reread it, team and room go under
/// the group's current symkey, and a square goes in the clear because it
/// has no membership to keep anyone out of. Handing that choice to the
/// call site would make "forgot to encrypt" a possible bug; here it is
/// not expressible.
public struct ChatService {

    private let messages: MessagesStore
    private let conversations: ConversationsStore
    private let symkeys: SymkeyStore
    private let outbox: MessageQueue

    /// The stranger gate. Optional because the gate is a property of a
    /// configured session and not of the send/receive machinery: the
    /// tests that exercise sealing and filing have no policy and want
    /// none, and a nil here means every sender is let through, which is
    /// what this seam did before the gate existed.
    private let policy: ContactPolicyStore?
    private let requests: MessageRequests?
    /// Asked whether a sender is in the address book. Supplied rather
    /// than reached for, so ``ContactPolicy`` and this service both stay
    /// out of ``ContactsStore``.
    private let isContact: (@Sendable (String) -> Bool)?
    /// Edits and withdraws waiting for their original. Over the messages'
    /// own store unless one is given.
    private let amendments: AmendmentsStore
    /// Announcements filed as they arrive — see ``AnnouncementsStore``.
    private var announcements: AnnouncementsStore { AnnouncementsStore(kv: messages.kv) }

    public init(
        messages: MessagesStore,
        conversations: ConversationsStore,
        symkeys: SymkeyStore,
        outbox: MessageQueue,
        policy: ContactPolicyStore? = nil,
        requests: MessageRequests? = nil,
        isContact: (@Sendable (String) -> Bool)? = nil,
        amendments: AmendmentsStore? = nil
    ) {
        self.amendments = amendments ?? AmendmentsStore(kv: messages.kv)
        self.messages = messages
        self.conversations = conversations
        self.symkeys = symkeys
        self.outbox = outbox
        self.policy = policy
        self.requests = requests
        self.isContact = isContact
    }

    /// The key material a send needs, which depends on where it is
    /// going. Group sends need nothing here — the key comes from
    /// ``SymkeyStore`` — so the P2P fields are optional and their
    /// absence is caught at the point it matters.
    public struct Keys: Sendable {
        public var privkey: Data?
        public var recipientPubkey: Data?

        public init(privkey: Data? = nil, recipientPubkey: Data? = nil) {
            self.privkey = privkey
            self.recipientPubkey = recipientPubkey
        }

        public static let none = Keys()
    }

    // MARK: - outbound

    /// Compose, seal, file and enqueue one text message.
    ///
    /// Returns the message **as stored** — plaintext in `content`, since
    /// we can obviously read our own, and the sealed copy is what the
    /// outbox carries. That difference is the point of ``MessagesStore``
    /// storing bodies open.
    @discardableResult
    public func sendText(
        _ text: String,
        in conversationId: String,
        as liveFid: String,
        keys: Keys = .none,
        now: Date = Date()
    ) throws -> ImMessage {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw Failure.emptyMessage }
        guard let conversation = try conversations.get(id: conversationId) else {
            throw Failure.noSuchConversation(conversationId)
        }

        var draft = ImMessage.text(
            type: conversation.type,
            from: liveFid,
            to: conversation.targetId,
            trimmed,
            now: now
        )
        draft.setId(fudpId: Self.newMessageId())
        return try send(draft, in: conversation, as: liveFid, keys: keys, now: now)
    }

    /// Seal, file and enqueue a message that has already been composed —
    /// the path a voice note, a file share or a protocol message takes.
    ///
    /// The message is named here if it has no id yet, for the same
    /// reason ``MessagesStore`` refuses to invent one: everything
    /// downstream refers to a message by it.
    @discardableResult
    public func send(
        _ draft: ImMessage,
        in conversation: Conversation,
        as liveFid: String,
        keys: Keys = .none,
        now: Date = Date()
    ) throws -> ImMessage {
        var stored = draft
        if stored.id == nil { stored.setId(fudpId: Self.newMessageId()) }
        stored.senderId = liveFid
        stored.targetId = conversation.targetId
        stored.type = conversation.type
        if stored.timestamp == nil { stored.timestamp = Self.millis(now) }

        // What goes on the wire is sealed; what we keep is not.
        var outgoing = stored
        try seal(&outgoing, for: conversation, keys: keys)

        // The stored copy keeps the plaintext and **not** the cipher —
        // the rule ``MessagesStore`` enforces anyway, applied here so
        // what this returns is what the store holds. The key version is
        // not ciphertext and is worth keeping: it records which key the
        // message went out under.
        stored.symkeyVersion = outgoing.symkeyVersion
        stored.body = nil
        stored.status = .pending
        stored.unread = false

        try messages.put(stored, in: conversation.id)
        try conversations.record(stored, myFid: liveFid)
        try outbox.enqueue(outgoing, in: conversation.id, now: now)
        // Ours, so there is nothing for us to confirm.
        try? announcements.note(stored, in: conversation.id, confirmed: true, now: now)
        if conversation.type == .p2p, stored.contentType?.isDisplayable == true {
            acceptPeer(conversation.targetId, as: liveFid)
        }
        return stored
    }

    /// "Delete for Me": the message leaves this device's copy of the thread
    /// for good. Everyone else keeps theirs. Its id is remembered in
    /// ``DeletedMessagesStore`` so an echo or a history share cannot file it
    /// again. One of ours still in the outbox is taken off it: nobody has it
    /// yet. When it was the thread's newest, the list preview is rebuilt.
    @discardableResult
    public func deleteLocally(_ message: ImMessage, in conversationId: String, as liveFid: String) throws -> Bool {
        guard let id = message.id else { return false }
        let wasLatest = (try? messages.latest(in: conversationId))?.id == id
        try DeletedMessagesStore(kv: messages.kv).mark(id, in: conversationId)
        if message.isOutgoing(from: liveFid), message.status == .pending || message.status == nil {
            try outbox.cancel(id: id)
        }
        let removed = try messages.delete(messageId: id, in: conversationId)
        if removed, wasLatest {
            _ = try? conversations.rebuild(id: conversationId, from: messages, myFid: liveFid)
        }
        return removed
    }

    /// Forget one of ours that never went out: off the outbox and out of
    /// the store, so it stays gone. Nobody received it, so there is nothing
    /// to withdraw. Anything but our own failed message is left alone.
    @discardableResult
    public func discardUnsent(_ message: ImMessage, in conversationId: String, as liveFid: String) throws -> Bool {
        guard let id = message.id, message.isOutgoing(from: liveFid), message.status == .failed
        else { return false }
        try outbox.cancel(id: id)
        return try messages.delete(messageId: id, in: conversationId)
    }

    /// Forward `sources` (oldest first) into `conversation`: each goes as a
    /// new message of its own type from `liveFid` — see ``MessageForward`` —
    /// then `comment`, when given, as a text after them. Each is sealed for
    /// `conversation` the way any message to it is. Returns them as stored.
    @discardableResult
    public func forward(
        _ sources: [ImMessage],
        to conversation: Conversation,
        as liveFid: String,
        keys: Keys = .none,
        comment: String? = nil,
        now: Date = Date()
    ) throws -> [ImMessage] {
        let startMs = Self.millis(now)
        var drafts = MessageForward.copies(
            of: sources, type: conversation.type, from: liveFid, to: conversation.targetId,
            nowMs: startMs
        )
        let note = (comment ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        if !note.isEmpty {
            var text = ImMessage.text(type: conversation.type, from: liveFid, to: conversation.targetId, note)
            text.timestamp = startMs + Int64(drafts.count)
            drafts.append(text)
        }
        return try drafts.map { try send($0, in: conversation, as: liveFid, keys: keys, now: now) }
    }

    /// **Writing to someone accepts them**, as it does on Android: their
    /// replies, and their calls, must not come back as a stranger's. An
    /// explicit block wins — messaging a blocked peer does not quietly
    /// unblock them. Best effort: a policy that cannot be written costs a
    /// message request later, not this send.
    public func acceptPeer(_ fid: String, as liveFid: String) {
        guard let policy, !fid.isEmpty, fid != liveFid else { return }
        _ = try? policy.mutate(liveFid: liveFid) { p in
            if !p.isBlocked(fid) && !p.isAllowed(fid) { p.allow(fid) }
        }
    }

    /// Seal a body the way `conversation` requires. Throws rather than
    /// falling back to plaintext: the alternative to a thrown error here
    /// is a private message on the wire in the clear.
    private func seal(_ message: inout ImMessage, for conversation: Conversation, keys: Keys) throws {
        switch conversation.type {
        case .square:
            // Nothing to seal. Anyone may join a square, so a key shared
            // with everyone who asks would imply a privacy it does not
            // have.
            return
        case .team, .room:
            try symkeys.seal(&message, for: conversation.targetId)
        case .p2p:
            guard let privkey = keys.privkey, let pubkey = keys.recipientPubkey else {
                throw Failure.noRecipientKey(conversation.targetId)
            }
            try message.sealBody(privkey: privkey, recipientPubkey: pubkey)
        }
    }

    // MARK: - inbound

    /// What arriving traffic turned into.
    public enum Received: Equatable, Sendable {
        /// A message for a conversation, filed and counted.
        case message(ImMessage)
        /// A receipt that advanced one of our own messages.
        case receipt(ImMessage)
        /// Something we filed but could not open — the cue to ask for
        /// the key version it names.
        case sealed(ImMessage, symkeyVersion: Int64?)
        /// Nothing to do with a transcript: a typing indicator, a
        /// presence ping, a room notification. The caller routes these.
        case signal(ImMessage)
        /// From someone this identity has not agreed to hear from. It is
        /// stored, but under no conversation — see ``MessageRequests``.
        /// `prompt` asks the UI to raise it now rather than badge it.
        case held(ImMessage, prompt: Bool)
        /// An edit or withdraw changed one of the transcript's messages;
        /// this is that message as now stored.
        case amended(ImMessage)
        case ignored(reason: String)
    }

    /// File one inbound message.
    ///
    /// A body we cannot open is **kept sealed and flagged**, not
    /// dropped. After a key rotation a batch will contain some of these,
    /// and each is a row to show as locked and a key to go and ask for —
    /// throwing them away would silently lose messages that become
    /// readable minutes later.
    @discardableResult
    public func receive(
        _ message: ImMessage,
        as liveFid: String,
        privkey: Data? = nil,
        now: Date = Date()
    ) throws -> Received {
        guard message.hasFudpId else { return .ignored(reason: "unnamed message") }
        guard let type = message.type,
              let conversationId = message.conversationId(for: liveFid)
        else { return .ignored(reason: "no route") }

        // **Open first.** Every branch below asks what the body says —
        // a receipt reads `content` to learn whether it means delivered
        // or read, a signal is routed on its payload — and a sealed body
        // says nothing until it is opened.
        //
        // Doing this after the receipt branch is why delivery and read
        // receipts silently did nothing: they arrive sealed like any
        // other P2P message, `Receipt.kind(of:)` read a nil `content`,
        // and every receipt was discarded as "matched nothing". The
        // sender's message then sat at `sent` forever. Android opens
        // before its own RECEIPT branch for exactly this reason.
        // **A P2P message has to be from whom it says.** The group flavours
        // cannot check this yet — a shared key or no key proves nothing
        // about which member wrote — but a P2P envelope can, so a forged
        // one goes no further: not into a transcript, a request list, a
        // receipt or a key exchange.
        if type == .p2p, let forged = message.forgedP2pSenderReason(liveFid: liveFid) {
            return .ignored(reason: "P2P message from \(message.senderId ?? "nobody") \(forged)")
        }

        var stored = message
        var opened = true
        if stored.isSealed {
            switch type {
            case .team, .room:
                opened = (try? symkeys.open(&stored, for: stored.targetId ?? "")) ?? false
            case .p2p:
                opened = privkey.map { stored.openBody(privkey: $0) } ?? false
            case .square:
                opened = false
            }
            // Same rule as the send path: once the plaintext is beside
            // it the sealed body is redundant, and the store drops it —
            // so drop it here too, and return what was actually stored.
            if opened { stored.body = nil }
        }

        if stored.contentType == .receipt {
            // A receipt we cannot open is not a receipt we can act on,
            // and there is nothing to file: it names someone else's
            // message and carries no transcript content of its own.
            guard opened else { return .ignored(reason: "receipt still sealed") }
            guard let origin = Receipt.originConversationId(for: stored),
                  let updated = try Receipt.apply(stored, in: origin, messages: messages)
            else { return .ignored(reason: "receipt matched nothing") }
            return .receipt(updated)
        }
        if MessageAmend.isAmend(stored) {
            return try receiveAmend(stored, opened: opened, in: conversationId, as: liveFid)
        }
        guard stored.contentType?.isDisplayable == true else {
            return .signal(stored)
        }

        // **A team notice is text on the wire and a signal in meaning.**
        // Android sends `[TEAM_INVITE]…` with its ordinary text sender,
        // so it arrives looking like something somebody said. Filed, it
        // would be a line of protocol in a transcript — or, from a sender
        // not yet accepted, a message request, which is where the
        // invitation that most needs seeing would be least seen. So it
        // skips the stranger gate like every other signal does; its own
        // gate is that nothing is carved until the chain confirms it
        // (see ``TeamNotice``). A blocked sender still gets nothing.
        if type == .p2p, opened, stored.contentType == .text,
           TeamNotice.parse(stored.content) != nil {
            if let sender = stored.senderId, try isBlocked(sender, as: liveFid) {
                return .ignored(reason: "team notice from blocked sender \(sender)")
            }
            return .signal(stored)
        }

        // **The stranger gate**, and it sits exactly here on purpose.
        //
        // Android puts it earlier, in front of everything inbound, which
        // also quarantines control traffic — a receipt, a room
        // invitation, a key share — from anyone not yet accepted. That
        // is the wrong place for two reasons: those messages carry no
        // transcript content to show in a request list, and each already
        // has a gate of its own that is stricter than this one (a room
        // notification is checked against the room's owner, a key
        // against the entity's). Filtering them by sender as well would
        // hold half a protocol exchange in a queue nobody can act on.
        //
        // So the gate guards the one thing it is actually for: whether a
        // stranger may put a row in the thread list.
        if let verdict = try strangerVerdict(for: stored, as: liveFid, now: now) {
            return verdict
        }

        // Deleted here: the echo of our own group message, say, is not news.
        if let id = stored.id, try DeletedMessagesStore(kv: messages.kv).contains(id, in: conversationId) {
            return .ignored(reason: "deleted on this device")
        }

        stored.status = .delivered
        stored.deliveredAt = Self.millis(now)
        stored.unread = !message.isOutgoing(from: liveFid)
        // An edit or withdraw that came first is waiting for this message.
        try amendments.applyHeld(to: &stored, in: conversationId)

        try messages.put(stored, in: conversationId)
        try conversations.record(stored, myFid: liveFid)
        try? announcements.note(stored, in: conversationId, confirmed: stored.isOutgoing(from: liveFid), now: now)
        return opened ? .message(stored) : .sealed(stored, symkeyVersion: stored.symkeyVersion)
    }

    // MARK: - opening what was filed sealed

    /// Open the rows of a group conversation that were filed sealed,
    /// now that a key for the entity has arrived.
    ///
    /// **A key arriving is retroactive, and nothing used to act on it.**
    /// ``receive(_:as:privkey:now:)`` files a body it cannot open as
    /// ``Received/sealed(_:symkeyVersion:)`` and keeps the body
    /// precisely so this can happen later — but the arrival of the key
    /// never came back to the transcript. So a member who asked for a
    /// key, was given it, and stored it still read "Sealed with key v1 —
    /// not held here" over messages whose key was by then sitting in
    /// ``SymkeyStore``. Android has done this since the beginning
    /// (`ImManager.redecryptPendingMessages`); this is the missing half
    /// on the Mac.
    ///
    /// Scoped to one entity because that is what a key tells us about,
    /// and it is the entity id either flavour keys under: a team's and a
    /// room's `targetId` *is* the entity, which is why the same call
    /// opens both and why the conversation type is the only thing that
    /// has to be guessed.
    ///
    /// Returns the rows that opened — empty when there was nothing
    /// sealed, or when the key still does not fit, both of which are
    /// ordinary. The conversation summary is rewritten only if something
    /// changed, since the preview of a thread whose newest row was
    /// sealed is wrong until then.
    @discardableResult
    public func openSealed(
        forEntity entityId: String, as liveFid: String
    ) throws -> [ImMessage] {
        guard !entityId.isEmpty else { return [] }
        // Holding no key at all is the common case for an entity we were
        // never given one for, and it settles the question by reading
        // key names only — no row is decrypted, and the whole-transcript
        // scan below never starts.
        guard !(try symkeys.versions(for: entityId)).isEmpty else { return [] }
        var opened: [ImMessage] = []
        // A key names an entity, not a flavour. Both ids are cheap to
        // try — a conversation that is not there holds no messages —
        // and asking the stores which one it is would be two reads to
        // save nothing.
        for type in [ImType.team, ImType.room] {
            let conversationId = Conversation.id(type: type, targetId: entityId)
            opened += try openSealed(in: conversationId, entityId: entityId, as: liveFid)
        }
        return opened
    }

    private func openSealed(
        in conversationId: String, entityId: String, as liveFid: String
    ) throws -> [ImMessage] {
        var opened: [ImMessage] = []
        for message in try messages.sealed(in: conversationId) {
            guard let id = message.id else { continue }
            var candidate = message
            guard (try? symkeys.open(&candidate, for: entityId)) == true else { continue }
            // Same rule as every other write path: once the plaintext is
            // beside it the sealed body is redundant.
            candidate.body = nil
            _ = try amendments.applyHeld(to: &candidate, in: conversationId)
            let updated = try messages.mutate(messageId: id, in: conversationId) { stored in
                stored.content = candidate.content
                stored.data = candidate.data
                stored.body = nil
                stored.editedAt = candidate.editedAt
                stored.editId = candidate.editId
                stored.editHistory = candidate.editHistory
                stored.withdrawn = candidate.withdrawn
                stored.withdrawnAt = candidate.withdrawnAt
            }
            if let updated {
                opened.append(updated)
                // A sealed row says nothing until now, so an announcement
                // in it is first seen here.
                try? announcements.note(updated, in: conversationId, confirmed: updated.isOutgoing(from: liveFid))
            }
        }
        opened += try openHeldEdits(in: conversationId, entityId: entityId)
        // The thread's cached preview was built from a row that said
        // nothing, so it has to be recomputed — but *not* through
        // ``ConversationsStore/record(_:myFid:)``, which counts every
        // incoming message as one more unread. These rows were counted
        // when they were filed; passing them again would inflate the
        // badge by the size of the backlog we just opened. ``rebuild``
        // recounts unread from the messages' own flags instead, which is
        // the only reading that stays right however often this runs.
        if !opened.isEmpty {
            try conversations.rebuild(id: conversationId, from: messages, myFid: liveFid)
        }
        return opened
    }

    /// Ask the policy about an inbound message, and act on the answer.
    ///
    /// Returns nil when the message should go on to be filed normally —
    /// which is every case except a stranger's, and every case at all
    /// when no policy is configured.
    ///
    /// **Only P2P.** A square is open by definition, and being in a team
    /// or a room already means the conversation was accepted; running
    /// group traffic through a per-sender gate would quarantine a group
    /// chat one member at a time.
    private func strangerVerdict(
        for stored: ImMessage,
        as liveFid: String,
        now: Date
    ) throws -> Received? {
        guard let policy, let requests else { return nil }
        guard stored.type == .p2p else { return nil }
        guard let sender = stored.senderId, sender != liveFid else { return nil }
        guard !stored.isOutgoing(from: liveFid) else { return nil }

        let current = try policy.load(liveFid: liveFid)
        switch current.decide(sender: sender, isContact: isContact?(sender) ?? false) {
        case .deliver:
            return nil

        case .acceptAndDeliver:
            // Remembering them is the point: the *next* message from
            // this sender must not ask the same question again.
            try policy.mutate(liveFid: liveFid) { $0.allow(sender) }
            return nil

        case .hold(let prompt):
            // Over the cap, `hold` keeps nothing and says so. Reporting
            // that as ignored rather than held is deliberate: there is
            // no new request to show, and a count that kept climbing
            // would promise messages this device no longer has.
            guard try requests.hold(stored, from: sender, now: now) else {
                return .ignored(reason: "message request cap reached for \(sender)")
            }
            return .held(stored, prompt: prompt)

        case .drop:
            return .ignored(reason: "blocked sender \(sender)")
        }
    }

    /// Whether this identity has blocked `sender`.
    private func isBlocked(_ sender: String, as liveFid: String) throws -> Bool {
        guard let policy, sender != liveFid else { return false }
        return try policy.load(liveFid: liveFid).blacklist.contains(sender)
    }

    // MARK: - receipts

    /// Acknowledge someone else's message: build a receipt, seal it, and
    /// put it in the outbox.
    ///
    /// A receipt is **not filed in the transcript**, which is why this
    /// does not go through ``send(_:in:as:keys:now:)``. It carries no
    /// content of its own — ``Conversation/preview(for:)`` renders it as
    /// the empty string — so filing one would blank the thread's preview
    /// and count a message that is not a message.
    ///
    /// Always P2P, whatever kind of conversation the subject was in: a
    /// receipt is addressed to the one sender, not to a group.
    ///
    /// Returns nil when there is nothing to acknowledge — our own
    /// message, an unnamed one, or a sender we cannot address.
    @discardableResult
    public func acknowledge(
        _ message: ImMessage,
        kind: Receipt.Kind,
        as liveFid: String,
        keys: Keys,
        now: Date = Date()
    ) throws -> ImMessage? {
        guard let subjectId = message.id, !subjectId.isEmpty else { return nil }
        guard let senderId = message.senderId, !senderId.isEmpty else { return nil }
        // Acknowledging ourselves would be a message to nobody, and for
        // self-chat it would be a message to ourselves in a loop.
        guard senderId != liveFid else { return nil }

        var receipt = ImMessage.receipt(
            from: liveFid, to: senderId,
            originalMessageId: subjectId, read: kind == .read, now: now
        )
        receipt.setId(fudpId: Self.newMessageId())

        // Sealed like any other P2P body. A receipt naming a message id
        // is not nothing to an observer, and the rule is the same one
        // the send path follows: fail rather than fall back to plaintext.
        guard let privkey = keys.privkey, let pubkey = keys.recipientPubkey else {
            throw Failure.noRecipientKey(senderId)
        }
        try receipt.sealBody(privkey: privkey, recipientPubkey: pubkey)

        _ = try outbox.enqueue(receipt, in: Conversation.id(type: .p2p, targetId: senderId), now: now)
        return receipt
    }

    // MARK: - reading

    /// One screenful of a conversation, oldest first.
    public func page(
        _ conversationId: String, before: String? = nil, limit: Int = 50
    ) throws -> MessagesStore.Page {
        try messages.page(in: conversationId, before: before, limit: limit)
    }

    /// Opening a thread: clear its unread count and the messages' own
    /// flags. The two are separate stores and separate facts — see
    /// ``ConversationsStore/markRead(id:)``.
    ///
    /// Returns the messages that were actually flipped to read. Each one
    /// from someone else is a read receipt we now owe them — see
    /// ``acknowledge(_:kind:as:keys:now:)``.
    @discardableResult
    public func markRead(_ conversationId: String, now: Date = Date()) throws -> [ImMessage] {
        try conversations.markRead(id: conversationId)
        return try messages.markAllRead(in: conversationId, at: now)
    }

    // MARK: - edit / withdraw

    /// An inbound EDIT or withdraw. Never filed as a row: it changes one.
    ///
    /// A replay is caught upstream by ``SeenMessagesStore``; one that slips
    /// past (our own group echo, say) applies as a duplicate and changes
    /// nothing. An edit we cannot open waits for its key, and one whose
    /// original has not arrived waits for that — a withdraw needs no
    /// content, so a sealed one still lands.
    private func receiveAmend(
        _ op: ImMessage, opened: Bool, in conversationId: String, as liveFid: String
    ) throws -> Received {
        guard let originalId = MessageAmend.target(of: op) else {
            return .ignored(reason: "amendment names no message")
        }
        if op.type == .p2p, let sender = op.senderId, try isBlocked(sender, as: liveFid) {
            return .ignored(reason: "amendment from blocked sender \(sender)")
        }
        if op.contentType == .edit && !opened {
            try amendments.hold(op, in: conversationId)
            return .ignored(reason: "edit still sealed")
        }
        guard let original = try messages.get(messageId: originalId, in: conversationId),
              !(op.contentType == .edit && original.isSealed)
        else {
            try amendments.hold(op, in: conversationId)
            return .ignored(reason: "amendment waits for \(originalId)")
        }
        var outcome = MessageAmend.Outcome.rejected
        var amended = original
        outcome = MessageAmend.apply(op, to: &amended)
        guard outcome == .applied else {
            return .ignored(reason: "amendment \(op.id ?? "?") of \(originalId): \(outcome)")
        }
        try store(amended, in: conversationId, as: liveFid)
        return .amended(amended)
    }

    /// Write an amended original back under its own key, and refresh the
    /// thread's preview without counting it as news.
    private func store(_ amended: ImMessage, in conversationId: String, as liveFid: String) throws {
        guard let id = amended.id else { return }
        try messages.mutate(messageId: id, in: conversationId) { $0 = amended }
        if amended.status != .quarantined {
            try conversations.rebuild(id: conversationId, from: messages, myFid: liveFid)
        }
    }

    /// Held edits in a group conversation whose key may just have arrived.
    private func openHeldEdits(in conversationId: String, entityId: String) throws -> [ImMessage] {
        var changed: [ImMessage] = []
        for (key, op) in try amendments.all(in: conversationId) where op.isSealed {
            var candidate = op
            guard (try? symkeys.open(&candidate, for: entityId)) == true else { continue }
            candidate.body = nil
            try amendments.replace(candidate, key: key, in: conversationId)
            guard let originalId = MessageAmend.target(of: candidate),
                  var original = try messages.get(messageId: originalId, in: conversationId),
                  !original.isSealed
            else { continue }
            if try amendments.applyHeld(to: &original, in: conversationId) {
                try messages.mutate(messageId: originalId, in: conversationId) { $0 = original }
                changed.append(original)
            }
        }
        return changed
    }

    /// Whether the UI should offer Edit/Withdraw on `message` now.
    public func canAmend(_ message: ImMessage, as liveFid: String, now: Date = Date()) -> Bool {
        MessageAmend.canAmend(message, as: liveFid, nowMs: Self.millis(now))
    }

    /// Replace the text of a message we sent. Applied here at once, then
    /// the EDIT goes out through the outbox. Returns the message as stored.
    @discardableResult
    public func edit(
        _ messageId: String,
        in conversation: Conversation,
        to text: String,
        as liveFid: String,
        keys: Keys = .none,
        now: Date = Date()
    ) throws -> ImMessage {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw Failure.emptyMessage }
        guard let original = try messages.get(messageId: messageId, in: conversation.id),
              canAmend(original, as: liveFid, now: now), MessageAmend.isEditable(original)
        else { throw Failure.tooLateToAmend }
        if original.content == trimmed { return original }
        let op = MessageAmend.edit(of: original, text: trimmed, nowMs: Self.millis(now))
        return try sendAmend(op, of: original, in: conversation, as: liveFid, keys: keys, now: now)
    }

    /// Withdraw a message we sent: tell the recipients' apps to remove it.
    /// Deleting its DOCK item is the courier's half —
    /// ``MessageCourier/deleteOwnItem(dockUrl:dockId:now:)`` — and comes first.
    ///
    /// `checkedAt` is when the user asked. The notice is signed no later
    /// than the window's end, so a slow DOCK delete in between cannot push
    /// it outside a window the user was inside of.
    @discardableResult
    public func withdraw(
        _ messageId: String,
        in conversation: Conversation,
        as liveFid: String,
        keys: Keys = .none,
        checkedAt: Date,
        fallbackText: String = "[Withdrew a message]",
        now: Date = Date()
    ) throws -> ImMessage {
        guard let original = try messages.get(messageId: messageId, in: conversation.id),
              canAmend(original, as: liveFid, now: checkedAt),
              let sentAt = original.timestamp
        else { throw Failure.tooLateToAmend }
        let at = min(Self.millis(now), sentAt + MessageAmend.windowMs)
        let op = MessageAmend.withdraw(of: original, fallbackText: fallbackText, nowMs: at)
        return try sendAmend(op, of: original, in: conversation, as: liveFid, keys: keys, now: now)
    }

    private func sendAmend(
        _ op: ImMessage, of original: ImMessage, in conversation: Conversation,
        as liveFid: String, keys: Keys, now: Date
    ) throws -> ImMessage {
        var stored = op
        stored.setId(fudpId: Self.newMessageId())
        var amended = original
        guard MessageAmend.apply(stored, to: &amended) == .applied else { throw Failure.tooLateToAmend }

        var outgoing = stored
        try seal(&outgoing, for: conversation, keys: keys)
        // Queue first: a local change that never leaves would show the
        // author an edit nobody else will see.
        try outbox.enqueue(outgoing, in: conversation.id, now: now)
        try store(amended, in: conversation.id, as: liveFid)
        return amended
    }

    // MARK: - helpers

    /// A fresh 64-bit message id.
    ///
    /// The FUDP layer names messages in the finished system, and this is
    /// the same thing its `generateMessageId` does — the transport picks
    /// a random 64-bit number and both ends refer to the message by it.
    /// Nothing about the *value* is FUDP-specific, which is why the pane
    /// can name a message today and 9.2.4b can hand the job to the node
    /// without anything downstream noticing.
    public static func newMessageId() -> Int64 {
        ImMessage.newFudpId()
    }

    static func millis(_ date: Date) -> Int64 {
        Int64(date.timeIntervalSince1970 * 1000)
    }

    public enum Failure: Error, Equatable, CustomStringConvertible {
        case emptyMessage
        case noSuchConversation(String)
        case noRecipientKey(String)
        case tooLateToAmend

        public var description: String {
            switch self {
            case .emptyMessage:
                return "ChatService: nothing to send"
            case .noSuchConversation(let id):
                return "ChatService: no conversation \(id)"
            case .noRecipientKey(let fid):
                return String(localized: "\(fid) has never published a pubkey, so there is nothing to encrypt a message to. They need to spend from that FID at least once.")
            case .tooLateToAmend:
                return String(localized: "A message can only be edited or withdrawn within 10 minutes of sending.")
            }
        }
    }
}
