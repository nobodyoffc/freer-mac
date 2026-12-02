import Foundation

/// Forwarding messages to another chat: the rules, independent of
/// transport, store or UI. The port of Android's `MessageForward.java`, with
/// the same cases (`MessageForwardTests` / `MessageForwardTest`).
///
/// **Wire (v1).** A forward is a fresh message of the original's own type —
/// text, file (HAT), voice or stream — written and signed by the forwarder,
/// with a new id and no link to the original. Every client that can show the
/// original type shows the copy, old ones included. `FORWARD` is not used
/// yet: a copy that names its author would need every client to draw it, and
/// the name could not be proven anyway (the author's signature covered the
/// original thread, not this one).
///
/// **Files.** A HAT message carries its file's symkey and DISK locations, so
/// forwarding it hands the file over without uploading it again. `local://`
/// locations are paths on this device and are dropped from the copy.
///
/// **Never a file to a square.** Square messages are not encrypted, so the
/// file's symkey would be published to the DOCK and to anyone reading the
/// square. See ``canReceiveFile(_:)``.
public enum MessageForward {

    /// The most messages one forward may carry.
    public static let maxMessages = 100

    /// Whether a forwarded file may go to a thread of `type`: only one whose
    /// messages are encrypted, since a HAT carries its file's key in the clear.
    public static func canReceiveFile(_ type: ImType) -> Bool {
        switch type {
        case .p2p, .team, .room: return true
        case .square: return false
        }
    }

    /// The content types a person can forward.
    public static func isForwardableType(_ type: ContentType?) -> Bool {
        switch type {
        case .text, .hat, .voice, .stream: return true
        default: return false
        }
    }

    /// Whether `message` can be forwarded as it stands on this device. A
    /// caller also refuses a nobody's file or voice, which this cannot tell.
    public static func isForwardable(_ message: ImMessage) -> Bool {
        guard isForwardableType(message.contentType),
              !message.isWithdrawn, !message.isSealed,
              message.status != .quarantined
        else { return false }
        switch message.contentType {
        case .text:
            return !(message.content ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        case .hat:
            // A file of ours still uploading, or whose upload failed, has no
            // finished HAT (no key, no remote location) to pass on yet.
            if message.status == .pending || message.status == .failed { return false }
            return wireHat(message.content) != nil
        case .voice, .stream:
            return !(message.data ?? Data()).isEmpty
        default:
            return false
        }
    }

    /// A new, unsent copy of `source` for the thread `type`/`targetId`, or nil
    /// when it cannot go there. Id and seal are left to ``ChatService/send``.
    public static func copy(
        of source: ImMessage, type: ImType, from senderId: String, to targetId: String,
        now: Date = Date()
    ) -> ImMessage? {
        guard isForwardable(source) else { return nil }
        if source.contentType == .hat && !canReceiveFile(type) { return nil }
        switch source.contentType {
        case .text:
            return .text(type: type, from: senderId, to: targetId, source.content ?? "", now: now)
        case .hat:
            guard let hat = wireHat(source.content) else { return nil }
            return .hat(type: type, from: senderId, to: targetId, hatJson: hat.wireJson(), now: now)
        case .voice:
            return .voice(type: type, from: senderId, to: targetId,
                          metaJson: source.content ?? "{}", data: source.data ?? Data(), now: now)
        case .stream:
            return .stream(type: type, from: senderId, to: targetId,
                           metaJson: source.content ?? "{}", data: source.data ?? Data(), now: now)
        default:
            return nil
        }
    }

    /// Copies of `sources`, in order, for one thread. They get rising
    /// timestamps from `nowMs`, so a batch keeps its order where it is sorted
    /// by time. Sources that cannot go there are skipped.
    public static func copies(
        of sources: [ImMessage], type: ImType, from senderId: String, to targetId: String,
        nowMs: Int64
    ) -> [ImMessage] {
        var out: [ImMessage] = []
        for source in sources {
            guard var copy = copy(of: source, type: type, from: senderId, to: targetId) else { continue }
            copy.timestamp = nowMs + Int64(out.count)
            out.append(copy)
        }
        return out
    }

    /// The HAT of a file message, ready to send on: parsed, with this
    /// device's `local://` locations removed. Nil when it does not parse, or
    /// is encrypted with no key to pass on (an upload that never finished).
    static func wireHat(_ json: String?) -> Hat? {
        guard let json, !json.isEmpty, var hat = try? Hat.fromJson(json) else { return nil }
        if let locas = hat.locas {
            let remote = locas.filter { !$0.hasPrefix(Hat.localLocationPrefix) }
            hat.locas = remote.isEmpty ? nil : remote
        }
        let encrypted = !(hat.cipherIds ?? []).isEmpty
        if encrypted && (hat.key ?? "").isEmpty { return nil }
        return hat
    }
}
