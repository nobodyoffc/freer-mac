import SwiftUI
import FCCore
import FCDomain
import FCUI

/// Add or edit a single contact. Locally-editable fields live in the
/// form; on-chain identity facts (cid / pubkey / balance / cross-chain
/// addresses / etc.) come from the chain.
///
/// Two buttons, because there are two questions. **Look up** confirms
/// one FID you already have — an exact `base.freerByIds` fetch whose
/// answer fills the status panel. **Find…** is for when you don't have
/// it yet, and hands off to ``FidPickerSheet``, the app's one
/// search-and-choose surface. This sheet used to carry its own copy of
/// that search; it doesn't any more.
///
/// The resulting `Freer` is held in state and merged into the contact
/// at save time. The CID is set on-chain by the Freer themself and is
/// never editable here.
struct ContactEditorSheet: View {
    let session: ActiveSession
    let mode: ContactsView.EditorMode
    /// What the Titles field starts with for a new contact, e.g. "My guide"
    /// when the getting-started checklist adds the guide. Ignored when
    /// editing, where the contact's own titles are loaded.
    var initialTitles: String = ""
    /// Called after a successful save. The argument is the carve
    /// txid when the user chose **Save & carve**, nil for a
    /// local-only save.
    let onSaved: (_ carveTxid: String?) -> Void
    let onCancel: () -> Void

    @State private var fid: String = ""
    @State private var titlesInput: String = ""
    @State private var memo: String = ""
    /// FEIP12 `follow` / `followMute`: on, every kind, for a new contact.
    @State private var follow: Bool = true
    @State private var followMute: [String] = []
    @State private var showFollowKinds: Bool = false

    @State private var saveError: String?
    @State private var saving: Bool = false
    @State private var carving: Bool = false

    @State private var lookedUpFreer: Freer?
    @State private var lookingUp: Bool = false
    @State private var lookupError: String?
    @State private var lookupKnownOffChain: Bool = false

    /// Open request for the shared FID picker — this sheet no longer
    /// carries its own copy of "search Freers by CID".
    @State private var pick: FidPickerRequest?

    private var isEdit: Bool {
        if case .edit = mode { return true }
        return false
    }

    /// The contact being edited has a carve (confirmed or not), so it
    /// mirrors the chain: an edit is carved as an `update`, and a
    /// local-only save, which the next sync would overwrite, is not
    /// offered.
    private var isCarved: Bool {
        if case .edit(let original) = mode { return !(original.carveId ?? "").isEmpty }
        return false
    }

    /// Carved, but no sync has confirmed the carve yet. An update naming
    /// an add the chain has not accepted could be rejected, so wait.
    private var isPendingCarve: Bool {
        if case .edit(let original) = mode { return isCarved && original.onChain != true }
        return false
    }

    private var fidLooksValid: Bool {
        (try? FchAddress(fid: fid)) != nil
    }

    private var canSave: Bool {
        !saving && !carving && fidLooksValid
    }

    private var canLookup: Bool {
        !lookingUp && fidLooksValid
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            header

            Form {
                Section {
                    LabeledField(
                        "FID",
                        hint: (!fid.isEmpty && !fidLooksValid)
                            ? String(localized: "Not a FID — use Find… to search CIDs.")
                            : nil,
                        hintIsError: false
                    ) {
                        HStack(spacing: 8) {
                            TextField("", text: $fid, prompt: Text("F… or CID"))
                                .font(.system(.body, design: .monospaced))
                                .fieldInputStyle()
                                .disabled(isEdit)
                                .onSubmit { Task { await runLookup() } }
                                .onChange(of: fid) { _, newValue in
                                    // Stale results once the user
                                    // retypes — but not when a pick was
                                    // just adopted (that sets fid and
                                    // lookedUpFreer together).
                                    guard lookedUpFreer?.id != newValue else { return }
                                    lookedUpFreer = nil
                                    lookupKnownOffChain = false
                                    lookupError = nil
                                }

                            if !isEdit {
                                Button {
                                    pick = .one(
                                        title: String(localized: "Find a contact"),
                                        subtitle: String(localized: "Search your contacts, or look up a FID or CID on chain."),
                                        initialQuery: fid.trimmingCharacters(in: .whitespaces)
                                    )
                                } label: {
                                    Label("Find…", systemImage: "person.text.rectangle")
                                }
                                .help("Search contacts and the chain by FID or CID.")
                            }

                            Button {
                                Task { await runLookup() }
                            } label: {
                                if lookingUp {
                                    HStack(spacing: 4) {
                                        ProgressView().controlSize(.small)
                                        Text("Looking up…")
                                    }
                                } else {
                                    Label("Look up", systemImage: "magnifyingglass")
                                }
                            }
                            .disabled(!canLookup)
                            .help("Fetch this FID's on-chain record (cid, pubkey, balance).")
                        }
                    }

                    if let err = lookupError {
                        HStack(alignment: .top, spacing: 4) {
                            Image(systemName: "xmark.octagon.fill")
                            CopyableText(err, font: .caption)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        .foregroundStyle(.red)
                        .font(.caption)
                    } else if lookupKnownOffChain {
                        HStack(spacing: 6) {
                            Image(systemName: "questionmark.circle")
                            CopyableText(String(localized: "No on-chain record — this FID hasn't registered a Freer yet. You can still save the contact locally."))
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        .foregroundStyle(.orange)
                        .font(.caption)
                    } else if let f = lookedUpFreer {
                        onChainStatus(f)
                    }
                } header: {
                    Text(isEdit ? "Identity" : "New contact")
                }

                Section {
                    LabeledField(
                        String(localized: "Titles"),
                        hint: String(localized: "Comma-separated. Shown under the contact's name.")
                    ) {
                        TextField("", text: $titlesInput,
                                  prompt: Text("Friend, Engineer"))
                            .fieldInputStyle()
                    }

                    LabeledField(String(localized: "Memo")) {
                        TextEditor(text: $memo)
                            .font(.body)
                            .fieldEditorStyle(minHeight: 70, maxHeight: 140)
                    }
                } header: {
                    Text("Detail")
                }

                Section("Following") {
                    Toggle("Follow", isOn: $follow)
                    if follow {
                        DisclosureGroup(isExpanded: $showFollowKinds) {
                            ForEach(Contact.followKinds, id: \.self) { kind in
                                Toggle(Self.followKindLabel(kind), isOn: followKindBinding(kind))
                            }
                        } label: {
                            Text(followKindsSummary)
                        }
                    }
                }

                if let err = saveError {
                    Section {
                        CopyableText(err, font: .callout)
                            .foregroundStyle(.red)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
            .formStyle(.grouped)

            Divider()
            footer
        }
        .frame(minWidth: 540, minHeight: 580)
        .onAppear { loadFromMode() }
        .sheet(item: $pick) { request in
            FidPickerSheet(session: session, request: request) { picked in
                pick = nil
                if let one = picked.first { adopt(one) }
            } onCancel: {
                pick = nil
            }
        }
    }

    /// A pick from the shared picker becomes this contact's identity.
    /// The picker already has the on-chain record when there is one, so
    /// the status panel fills in without a second round-trip; when it
    /// doesn't, we ask, rather than leaving the panel silent about a
    /// FID we've never checked.
    private func adopt(_ picked: PickedFid) {
        fid = picked.fid
        lookupError = nil
        if let freer = picked.freer {
            lookedUpFreer = freer
            lookupKnownOffChain = false
        } else {
            lookedUpFreer = nil
            Task { await runLookup() }
        }
    }

    private var header: some View {
        HStack(spacing: 12) {
            if !fid.isEmpty, fidLooksValid {
                FidAvatarView(fid: fid, size: 40)
            } else {
                ZStack {
                    Circle()
                        .fill(Color.secondary.opacity(0.15))
                        .frame(width: 40, height: 40)
                    Image(systemName: "person.crop.circle")
                        .font(.title2)
                        .foregroundStyle(.secondary)
                }
            }
            Text(isEdit ? "Edit contact" : "Add contact")
                .font(.title2).bold()
            Spacer()
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
    }

    /// Android's `CreateContactActivity` action row: **Save** keeps
    /// the contact local-only (`onChain == false`), **Save & carve**
    /// additionally broadcasts the FEIP CONTACT tx (`carveContact()`).
    private var footer: some View {
        HStack {
            if isCarved {
                Text(isPendingCarve
                     ? "Its carve has not confirmed yet. Edit it once a block confirms it; one still unconfirmed after 2 hours is dropped at the next refresh."
                     : "On chain: an edit is carved as an update (small miner fee).")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button("Cancel", role: .cancel) { onCancel() }
                .keyboardShortcut(.cancelAction)
            if isCarved {
                // A carved contact can only be carved or cancelled.
            } else if session.canSign {
                saveButton
                    .buttonStyle(.bordered)
            } else {
                saveButton
                    .keyboardShortcut(.defaultAction)
                    .buttonStyle(.borderedProminent)
            }

            if session.canSign {
                Button {
                    Task { await saveAndCarve() }
                } label: {
                    if carving {
                        HStack(spacing: 6) {
                            ProgressView().controlSize(.small)
                            Text("Carving…")
                        }
                        .frame(width: 120)
                    } else {
                        Text(isCarved ? "Carve update" : "Save & carve").frame(width: 120)
                    }
                }
                .keyboardShortcut(.defaultAction)
                .buttonStyle(.borderedProminent)
                .disabled(!canSave || isPendingCarve)
                .help("Broadcast the contact as an encrypted FEIP CONTACT carve (small miner fee), then save it locally. Shows as On-chain once a block confirms it.")
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
    }

    private var saveButton: some View {
        Button {
            Task { await save() }
        } label: {
            if saving {
                HStack(spacing: 6) {
                    ProgressView().controlSize(.small)
                    Text("Saving…")
                }
                .frame(width: 100)
            } else {
                Text("Save").frame(width: 100)
            }
        }
        .disabled(!canSave)
        .help("Save locally only — nothing is written to the chain.")
    }

    @ViewBuilder
    private func onChainStatus(_ f: Freer) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Image(systemName: "checkmark.seal.fill").foregroundStyle(.green)
                Text("On-chain record").font(.caption.bold())
                    .foregroundStyle(.green)
                Spacer()
            }
            if let cid = f.cid, !cid.isEmpty {
                CopyableText(
                    display: "cid: \(cid)",
                    copy: cid,
                    font: .caption.monospaced()
                )
                .foregroundStyle(.secondary)
            }
            if let pkHex = f.pubkey, !pkHex.isEmpty {
                CopyableText(
                    display: String(localized: "pubkey: \(pkHex.elidingMiddle(head: 10, tail: 10))"),
                    copy: pkHex,
                    font: .caption.monospaced()
                )
                .foregroundStyle(.secondary)
            }
            HStack(spacing: 12) {
                if let bal = f.balance {
                    Text("balance: \(formatBch(bal))")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                if let h = f.lastHeight {
                    Text("last block: \(h)")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.tertiary)
                }
                if let cd = f.cdd {
                    Text("cdd: \(cd)")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.tertiary)
                }
            }
        }
        .padding(8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 6, style: .continuous)
                .fill(Color.green.opacity(0.08))
        )
    }

    private func formatBch(_ sats: Int64) -> String {
        let bch = Double(sats) / 100_000_000.0
        let f = NumberFormatter()
        f.minimumFractionDigits = 0
        f.maximumFractionDigits = 8
        return (f.string(from: NSNumber(value: bch)) ?? "0") + " FCH"
    }

    // MARK: - load / lookup / save

    private func loadFromMode() {
        if case .createFor(let prefill) = mode {
            fid = prefill
            titlesInput = initialTitles
        }
        if case .edit(let c) = mode {
            fid = c.id
            titlesInput = (c.titles ?? []).joined(separator: ", ")
            memo = c.memo ?? ""
            var setting = c
            setting.normalizeFollow()
            follow = setting.follow ?? true
            followMute = follow ? (setting.followMute ?? []) : []
            // Surface what we already know about the on-chain side
            // so the editor doesn't pretend the contact is "fresh"
            // when it isn't. Pubkey lives in `Contact` as 33 raw
            // bytes; reconstitute hex for the status panel.
            let pkHex = c.pubkey?
                .map { String(format: "%02x", $0) }
                .joined()
            if c.cid != nil || pkHex != nil || c.lastHeight != nil {
                var f = Freer()
                f.cid = c.cid
                f.pubkey = pkHex
                f.balance = c.balance
                f.lastHeight = c.lastHeight
                f.cdd = c.cdd
                lookedUpFreer = f
            }
        }
    }

    /// Confirm one exact FID against the chain. Anything that isn't a
    /// FID goes to ``FidPickerSheet`` instead — searching by CID is the
    /// picker's job now, in one place for the whole app.
    @MainActor
    private func runLookup() async {
        let term = fid.trimmingCharacters(in: .whitespaces)
        guard fidLooksValid, !term.isEmpty, !lookingUp else { return }
        lookingUp = true
        lookupError = nil
        lookupKnownOffChain = false
        defer { lookingUp = false }

        do {
            let freer = try await session.directory.freer(byId: term)
            if let freer {
                lookedUpFreer = freer
            } else {
                lookedUpFreer = nil
                lookupKnownOffChain = true
            }
        } catch {
            lookedUpFreer = nil
            lookupError = String(describing: error)
        }
    }

    /// The contact as currently described by the form: mode's base
    /// row + edited detail + any looked-up on-chain facts. Shared by
    /// the local save and the carve path.
    private func buildContact() -> Contact {
        let titles = titlesInput
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        let titlesField: [String]? = titles.isEmpty ? nil : titles
        let memoField: String? = memo.isEmpty ? nil : memo

        switch mode {
        case .create, .createFor:
            var c = Contact(
                id: fid,
                titles: titlesField,
                memo: memoField,
                follow: follow,
                followMute: followMuteField
            )
            if let f = lookedUpFreer {
                c = c.merging(f)
            }
            return c

        case .edit(let original):
            var c = original
            if let f = lookedUpFreer {
                c = c.merging(f)
            }
            c.titles = titlesField
            c.memo = memoField
            c.follow = follow
            c.followMute = followMuteField
            c.seeStatement = nil
            c.seeWritings = nil
            return c
        }
    }

    // MARK: - following

    private var followMuteField: [String]? {
        follow && !followMute.isEmpty ? followMute : nil
    }

    /// "All kinds", or how many of them are on.
    private var followKindsSummary: String {
        let total = Contact.followKinds.count
        let on = Contact.followKinds.filter { !followMute.contains($0) }.count
        return on == total
            ? String(localized: "All kinds")
            : String(localized: "\(on) of \(total) kinds")
    }

    /// One kind's switch. Turning every kind off is not following at all.
    private func followKindBinding(_ kind: String) -> Binding<Bool> {
        Binding(
            get: { !followMute.contains(kind) },
            set: { on in
                if on {
                    followMute.removeAll { $0 == kind }
                } else if !followMute.contains(kind) {
                    followMute.append(kind)
                }
                if Contact.followKinds.allSatisfy({ followMute.contains($0) }) {
                    follow = false
                    followMute = []
                }
            }
        )
    }

    static func followKindLabel(_ kind: String) -> String {
        switch kind {
        case "statement": return String(localized: "Statement")
        case "text": return String(localized: "Text")
        case "image": return String(localized: "Image")
        case "video": return String(localized: "Video")
        case "sound": return String(localized: "Sound")
        case "app": return String(localized: "App")
        case "service": return String(localized: "Service")
        case "protocol": return String(localized: "Protocol")
        case "code": return String(localized: "Code")
        default: return kind
        }
    }

    /// Adding a nobody as a contact is adding someone anyone can be. Asked
    /// once, when the contact is new; editing an existing one is not.
    private func confirmNobody() async -> Bool {
        if isEdit { return true }
        return await NobodyGate.confirm([fid.trimmingCharacters(in: .whitespaces)], .contact, session: session)
    }

    /// Local-only save — Android's `saveContactToDatabase` (which
    /// writes `onChain = false` and never touches the chain).
    @MainActor
    private func save() async {
        guard fidLooksValid else { return }
        guard await confirmNobody() else { return }
        saving = true
        saveError = nil
        defer { saving = false }

        do {
            try session.contacts.upsert(buildContact())
            onSaved(nil)
        } catch {
            saveError = String(describing: error)
        }
    }

    /// Android's `carveContact`: broadcast the FEIP CONTACT tx first,
    /// save locally only on success (mirroring the `onSuccess`
    /// callback), so a failed broadcast never leaves a row that
    /// pretends to be heading on-chain. The row stays `onChain ==
    /// false` until a chain sync confirms the carve.
    @MainActor
    private func saveAndCarve() async {
        guard fidLooksValid, session.canSign else { return }
        guard await confirmNobody() else { return }
        carving = true
        saveError = nil
        defer { carving = false }

        var contact = buildContact()
        do {
            let txid = try await session.carveContactOnChain(contact)
            // A first carve: remember it, so the row reads as pending and
            // a later edit carves an update of it, not a second add.
            if (contact.carveId ?? "").isEmpty {
                contact.carveId = txid
                contact.carvedAt = Date()
            }
            try session.contacts.upsert(contact)
            onSaved(txid)
        } catch {
            saveError = String(describing: error)
        }
    }
}
