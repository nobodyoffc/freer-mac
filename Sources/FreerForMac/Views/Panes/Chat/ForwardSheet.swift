import SwiftUI
import FCDomain
import FCUI

/// Where to forward messages: every chat this identity can post in now, of
/// every kind, most recent first; several may be ticked. Android's
/// `ForwardTargetActivity`.
///
/// The sheet only chooses. Sending is the pane's — it holds the per-recipient
/// keys a P2P copy is sealed with — and goes through
/// ``ChatService/forward(_:to:as:keys:comment:now:)``.
///
/// A file is never forwarded to a square: square messages are not encrypted,
/// so the file's key would go out in the clear (``MessageForward``). While a
/// file is among the messages, squares are left out of the list and a line
/// says why.
struct ForwardSheet: View {

    let session: ActiveSession
    let names: ChatNameBook
    /// What is being forwarded, oldest first.
    let sources: [ImMessage]
    let onSend: (_ targets: [Conversation], _ comment: String) -> Void
    let onClose: () -> Void

    @State private var targets: [Conversation] = []
    @State private var ticked: Set<String> = []
    @State private var query = ""
    @State private var comment = ""
    @State private var confirming = false

    private var hasFile: Bool { sources.contains { $0.contentType == .hat } }

    private var shown: [Conversation] {
        let term = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !term.isEmpty else { return targets }
        return targets.filter {
            title(of: $0).localizedStandardContains(term)
                || $0.targetId.localizedStandardContains(term)
                || contactLabel(of: $0)?.localizedStandardContains(term) == true
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label("Forward to", systemImage: "arrowshape.turn.up.right")
                    .font(.headline)
                Spacer()
                Button("Cancel", action: onClose)
                    .keyboardShortcut(.cancelAction)
            }

            Text(summary)
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(3)
            if hasFile {
                Text("Squares are not encrypted, so files can't be forwarded to them.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            HStack(spacing: 6) {
                Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
                TextField("", text: $query, prompt: Text("Search name, FID…"))
                    .textFieldStyle(.plain)
                    .autocorrectionDisabled()
            }
            .padding(6)
            .background(RoundedRectangle(cornerRadius: 6).strokeBorder(.quaternary))

            ScrollView {
                LazyVStack(alignment: .leading, spacing: 0) {
                    ForEach(shown, id: \.id) { conversation in
                        Button { toggle(conversation) } label: { row(conversation) }
                            .buttonStyle(.plain)
                        Divider()
                    }
                    if shown.isEmpty {
                        Text("No chats to forward to")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .padding(.vertical, 20)
                    }
                }
            }

            TextField("", text: $comment, prompt: Text("Add a message (optional)"), axis: .vertical)
                .lineLimit(1...4)
                .textFieldStyle(.roundedBorder)

            HStack {
                Spacer()
                Button(ticked.isEmpty ? String(localized: "Send") : String(localized: "Send (\(ticked.count))")) {
                    confirming = true
                }
                .keyboardShortcut(.defaultAction)
                .disabled(ticked.isEmpty)
            }
        }
        .padding(20)
        .frame(width: 460, height: 560)
        .onAppear(perform: load)
        .task(id: targets.map(\.targetId)) {
            names.resolve(targets.filter { $0.type == .p2p }.map(\.targetId), session: session)
        }
        .alert(confirmTitle, isPresented: $confirming) {
            Button("Send") { send() }
            Button("Cancel", role: .cancel) {}
        } message: {
            if hasFile {
                Text("Everyone in these chats will be able to open the forwarded files.")
            }
        }
    }

    private var summary: String {
        if sources.count == 1, let only = sources.first {
            return String(localized: "Forwarding: \(preview(only))")
        }
        return String(localized: "Forwarding \(sources.count) messages")
    }

    private var confirmTitle: String {
        String(localized: "Forward to \(ticked.count) chats?")
    }

    private func preview(_ message: ImMessage) -> String {
        switch message.contentType {
        case .hat: return String(localized: "[File]")
        case .voice: return String(localized: "[Voice]")
        case .stream: return String(localized: "[Stream]")
        default: return message.content ?? ""
        }
    }

    private func title(of conversation: Conversation) -> String {
        if conversation.type == .p2p, let cid = names.cid(of: conversation.targetId) { return cid }
        return ChatFormat.title(of: conversation)
    }

    /// The label the user gave a P2P target in Contacts; groups have none.
    private func contactLabel(of conversation: Conversation) -> String? {
        conversation.type == .p2p ? names.contactLabel(of: conversation.targetId) : nil
    }

    private func row(_ conversation: Conversation) -> some View {
        let style = ChatModeStyle.of(conversation.type)
        let on = ticked.contains(conversation.id)
        return HStack(spacing: 8) {
            Image(systemName: on ? "checkmark.circle.fill" : "circle")
                .foregroundStyle(on ? style.tint : .secondary)
            // As in the chat list: a person's circle for a P2P thread, the
            // group's square tile otherwise — a group id must never be
            // handed to the face maker.
            if conversation.type == .p2p {
                FidAvatarView(
                    fid: conversation.targetId, size: 28,
                    isNobody: names.isNobody(conversation.targetId)
                )
            } else {
                GroupAvatarView(groupId: conversation.targetId, ownerFid: conversation.avatarDid, size: 28)
            }
            VStack(alignment: .leading, spacing: 1) {
                Text(title(of: conversation)).lineLimit(1)
                if let label = contactLabel(of: conversation) {
                    Text(label).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                }
            }
            Spacer()
            // The list mixes every kind of chat, so each row says which.
            Image(systemName: style.systemImage)
                .font(.caption)
                .foregroundStyle(style.tint)
                .help(style.noun)
        }
        .padding(.vertical, 6)
        .contentShape(Rectangle())
    }

    private func toggle(_ conversation: Conversation) {
        if ticked.contains(conversation.id) { ticked.remove(conversation.id) } else { ticked.insert(conversation.id) }
    }

    /// Every chat the composer would let us write in, as ``ChatGate`` decides
    /// for each — the same rule, so the sheet cannot offer a chat whose copy
    /// would then fail to seal.
    private func load() {
        let all = ((try? session.conversations.all()) ?? []).sorted(by: Conversation.listOrder)
        targets = all.filter { conversation in
            if conversation.type == .p2p, NobodyBoard.isDefaultNobody(conversation.targetId) { return false }
            if hasFile, !MessageForward.canReceiveFile(conversation.type) { return false }
            return ChatGate.decide(session.chatGateFacts(for: conversation)).canSend
        }
    }

    private func send() {
        let chosen = targets.filter { ticked.contains($0.id) }
        guard !chosen.isEmpty else { return }
        onSend(chosen, comment)
    }
}
