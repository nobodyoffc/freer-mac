import SwiftUI
import FCDomain
import FCUI

/// Everything known about a FID — the page every id in this app links
/// to when a glance is not enough.
///
/// **Why this exists.** ``PaneHeader`` has to fit above twenty-odd
/// panes, so it shows an elided FID, three metrics as icons, and
/// balances rounded to a rail width. That is the right trade for a bar
/// you see constantly and the wrong one for the moments where the exact
/// value is the whole point: reading a pubkey out to someone, checking
/// whether a master is named, confirming a balance to the satoshi, or
/// finding out why a FID that "exists" has no on-chain record.
///
/// **It is not only about you.** The sheet started as the live
/// identity's page, and every fact it shows about your own FID — the
/// CID, the standing, the home map, whether the chain has ever heard of
/// it — is the same fact somebody wants about a service's owner, a
/// mail's sender, a code's publisher, a stranger in a square. So the
/// FID is a parameter. Pass none and it is your own; pass any other and
/// the local parts quietly change shape rather than lying: the key
/// state in the header only appears for an identity this Mac holds,
/// *In your contacts* only for one you have saved.
///
/// **Two sources, kept apart on purpose.** The local sections come from
/// ``KeyInfo`` and ``Contact`` and are true offline. Everything below
/// them comes from one `base.freerByIds` call and is the chain's
/// answer, which may be absent entirely: a FID that has never
/// transacted has no ``Freer``, and saying so plainly beats a page of
/// dashes.
///
/// The bar's cache is deliberately not reused. ``LiveFidInfo`` keeps
/// the eight fields the bar draws and drops the rest of the record —
/// master, guide, notice fee, income, expend, the home map, the
/// cross-chain addresses — which are exactly the fields somebody
/// opening a details page came to read. So this fetches the whole
/// `Freer` itself.
///
/// Read-only apart from one act: the rating button. A rating is not a
/// note about somebody, it is an on-chain statement weighted by the
/// coin-days it destroys, so it goes through its own sheet and its own
/// approval — see ``RateFreerSheet``.
struct FidDetailSheet: View {

    let session: ActiveSession
    /// Whose page this is. Defaults to the live identity, which is what
    /// the FID bar wants.
    let fid: String
    let onClose: () -> Void

    init(session: ActiveSession, fid: String? = nil, onClose: @escaping () -> Void) {
        self.session = session
        self.fid = fid ?? session.liveFid
        self.onClose = onClose
    }

    @State private var freer: Freer?
    @State private var contact: Contact?
    @State private var loading = true
    @State private var loadError: String?
    @State private var fetchedAt: Date?

    @State private var ratings: [RepuHist] = []
    @State private var ratingsTotal: Int64?
    @State private var ratingsCursor: [String]?
    @State private var ratingsLoading = false
    @State private var ratingsError: String?

    @State private var rating = false
    /// Open contact editor: `.createFor(fid)` to add this FID, `.edit` once it is one.
    @State private var editingContact: ContactsView.EditorMode?
    @State private var rateNote: String?

    /// The vault's own entry for this FID, when it has one. Nil for a
    /// stranger — which is the common case on this page now.
    private var keyInfo: KeyInfo? { session.setting.keyInfoMap[fid] }

    /// Whether this is the identity the user is currently living as.
    /// The one FID that may not be rated, and the one whose key state
    /// can speak in the present tense.
    private var isLive: Bool { fid == session.liveFid }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            header
            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    NobodyBanner(fid: fid, message: NobodyText.identity)
                    if let loadError {
                        CopyableText(loadError)
                            .font(.callout)
                            .foregroundStyle(.red)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    if let rateNote {
                        noteBanner(rateNote)
                    }
                    identitySection
                    if contact != nil { contactSection }
                    if freer != nil {
                        balanceSection
                        standingSection
                    } else if !loading {
                        noRecordSection
                    }
                    ratingsSection
                    if freer != nil {
                        homeSection
                        recordSection
                        otherChainsSection
                    }
                    groupSection
                }
                .padding(20)
            }

            Divider()
            footer
        }
        .frame(width: 580, height: 680)
        .task { await load() }
        .sheet(isPresented: $rating) {
            RateFreerSheet(session: session, ratee: fid, freer: freer) { txid in
                rating = false
                rateNote = String(localized: """
                    Rating broadcast — \(txid.elidingMiddle(head: 8, tail: 8)). \
                    It moves this FID's score when the block confirms.
                    """)
                Task { await load() }
            } onCancel: {
                rating = false
            }
        }
        .sheet(item: $editingContact) { mode in
            ContactEditorSheet(
                session: session,
                mode: mode,
                onSaved: { _ in
                    editingContact = nil
                    Task { await load() }
                },
                onCancel: { editingContact = nil }
            )
        }
    }

    // MARK: - chrome

    private var header: some View {
        HStack(spacing: 12) {
            FidAvatarView(
                fid: fid,
                size: 44,
                isNobody: freer?.isNobody == true
            )
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    NobodyChip(fid: fid, compact: false)
                    Text(displayName)
                        .font(.title3.bold())
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                Text(role)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .help(keyInfo.map { keyState($0).detail } ?? "")
            }
            Spacer()
            if loading {
                ProgressView().controlSize(.small)
            }
            contactButton
            rateButton
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 14)
    }

    /// The best name we have, in the order a reader would want it: the
    /// chain's CID, then whatever the vault or the contact book calls
    /// it, then nothing — never the FID, which is already on the page
    /// in full one line down.
    private var displayName: String {
        if let cid = currentCid { return cid }
        if let label = keyInfo?.label, !label.isEmpty { return label }
        return fid.elidingMiddle(head: 10, tail: 10)
    }

    private var currentCid: String? {
        guard let cid = freer?.cid ?? keyInfo?.activeCid ?? contact?.cid, !cid.isEmpty else {
            return nil
        }
        return cid
    }

    /// The names this FID has carried before. The chain's list includes
    /// the current one, which the CID row already shows.
    private var formerCids: [String] {
        (freer?.usedCids ?? []).filter { !$0.isEmpty && $0 != currentCid }
    }

    /// **The one act on a read-only page.** Disabled rather than hidden
    /// when it cannot be used, with the reason in the tooltip — the
    /// same refusal style as the rest of this app. A FID cannot rate
    /// itself, and a watch-only identity cannot sign anything.
    @ViewBuilder
    private var rateButton: some View {
        let blocked = rateBlockedReason
        Button {
            rating = true
        } label: {
            Label("Rate", systemImage: "hand.thumbsup")
        }
        .disabled(blocked != nil)
        .help(blocked ?? String(localized: "Rate this FID good or bad — an on-chain statement weighted by the coin-days it destroys"))
    }

    /// **Add** opens the contact editor with this FID filled in — Save
    /// keeps it local, Save & carve puts it on chain. Once it is a
    /// contact the button reads **Contact** and opens that contact.
    /// Not offered on the live identity's own page.
    @ViewBuilder
    private var contactButton: some View {
        if !isLive {
            if let contact {
                Button {
                    editingContact = .edit(contact)
                } label: {
                    Label("Contact", systemImage: "person.crop.circle")
                }
                .help(String(localized: "Open this contact"))
            } else {
                Button {
                    editingContact = .createFor(fid)
                } label: {
                    Label("Add", systemImage: "person.badge.plus")
                }
                .help(String(localized: "Add this FID to your contacts — save it locally, or carve it on chain"))
            }
        }
    }

    private var rateBlockedReason: String? {
        if isLive {
            return String(localized: "You are living as this FID — a FID cannot rate itself.")
        }
        if !session.canSign {
            return String(localized: "This identity has no prikey on this Mac, so it cannot sign a rating.")
        }
        if freer == nil && !loading {
            return String(localized: "This FID has no on-chain record, and a rating only applies to a FID that has one.")
        }
        return nil
    }

    private var footer: some View {
        HStack(spacing: 10) {
            Text(fetchedNote)
                .font(.caption2)
                .foregroundStyle(.secondary)
            Spacer()
            Button {
                Task { await load() }
            } label: {
                Label("Refresh", systemImage: "arrow.clockwise")
            }
            .disabled(loading)
            Button("Done", action: onClose).keyboardShortcut(.defaultAction)
        }
        .padding(12)
    }

    private var fetchedNote: String {
        guard let fetchedAt else { return String(localized: "Chain record not loaded") }
        return String(localized: "Chain record read \(fetchedAt.formatted(.relative(presentation: .named)))")
    }

    /// What this FID is *to the person reading*. For an identity in the
    /// vault that is its role; for anyone else it is the relationship,
    /// which is the honest answer — "Servant FID" would be a lie about
    /// a stranger who merely happens to have one.
    ///
    /// For a vault identity the key state rides along, since whether
    /// this Mac can sign as it is the one local fact worth a glance;
    /// the tooltip carries the longer explanation. A multisig group
    /// skips it — "Multisig group" already says the same thing.
    private var role: String {
        if let keyInfo {
            var name: String
            if fid == session.mainFid {
                name = String(localized: "Main FID")
            } else if let master = session.mainKeyInfo.master, master == fid {
                name = String(localized: "Master")
            } else {
                switch keyInfo.kind {
                case .main:     name = "Main FID"
                case .watched:  name = "Watched FID"
                case .multisig: name = "Multisig group"
                case .servant:  name = "Servant FID"
                }
            }
            if isLive { name += String(localized: " — live") }
            if keyInfo.kind != .multisig {
                name += " · " + keyState(keyInfo).headline.lowercased()
            }
            return name
        }
        if contact != nil { return String(localized: "In your contacts") }
        return String(localized: "Another FID")
    }

    // MARK: - local sections

    private var identitySection: some View {
        section(String(localized: "Identity")) {
            row("FID") {
                // Whole, not elided. Somebody opening this page wants
                // the string itself — the bar already has the short form.
                CopyableText(fid, font: .system(.body, design: .monospaced))
                    .fixedSize(horizontal: false, vertical: true)
            }
            row("CID") {
                if let cid = currentCid {
                    VStack(alignment: .leading, spacing: 2) {
                        CopyableText(cid, font: .body)
                        if !formerCids.isEmpty {
                            caption(String(localized: "Formerly ") + formerCids.joined(separator: ", "))
                        }
                    }
                } else {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("None registered").foregroundStyle(.secondary)
                        caption(String(localized: "A CID is a name bought on chain. Without one this FID is known by its address."))
                    }
                }
            }
            if let hex = pubkeyHex {
                row(String(localized: "Pubkey")) {
                    CopyableText(hex, font: .system(.caption, design: .monospaced))
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            if freer?.isNobody == true {
                row(String(localized: "Nobody")) {
                    VStack(alignment: .leading, spacing: 2) {
                        CopyableText(String(localized: "The prikey behind this FID is public")).foregroundStyle(.orange)
                        caption(String(localized: "Anyone can spend from it. Never send value here."), warning: true)
                    }
                }
            }
        }
    }

    /// The contact book's own words about this FID — the titles and
    /// memo somebody wrote to remember who this is. Absent for the
    /// vault's own identities and for anyone never saved.
    @ViewBuilder
    private var contactSection: some View {
        if let contact {
            section(String(localized: "In your contacts")) {
                if let titles = contact.titles, !titles.isEmpty {
                    row(String(localized: "Titles")) { Text(titles.joined(separator: " · ")) }
                }
                if let memo = contact.memo, !memo.isEmpty {
                    row(String(localized: "Memo")) {
                        Text(memo).fixedSize(horizontal: false, vertical: true)
                    }
                }
                row(String(localized: "Saved")) {
                    Text(Self.stamp.string(from: contact.addedAt)).foregroundStyle(.secondary)
                }
                if contact.onChain == true {
                    row(String(localized: "Carved")) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Yes")
                            caption(String(localized: "Your note about this FID is on chain, encrypted so only you can read it."))
                        }
                    }
                }
            }
        }
    }

    /// The key situation, phrased for whichever identity this is —
    /// `session.canSign` answers only for the live one, so a
    /// non-live entry reads its own ``KeyInfo`` instead.
    private func keyState(_ info: KeyInfo) -> (headline: String, detail: String) {
        let signable = info.hasPrivkey && info.kind.canSign
        if signable {
            return (String(localized: "Prikey held"),
                    isLive
                        ? String(localized: "This vault can sign transactions and decrypt messages for this FID.")
                        : String(localized: "This vault holds the key. Switch to this identity to sign as it."))
        }
        switch info.kind {
        case .multisig:
            return (String(localized: "Group address"),
                    String(localized: "Spending needs signatures from the other members too — collect them in the co-sign sheet."))
        case .watched:
            return ("Watch-only",
                    String(localized: "No prikey here. Transactions can be built but must be signed elsewhere."))
        default:
            return (String(localized: "No prikey"),
                    String(localized: "This identity can be read but not spent from on this Mac."))
        }
    }

    // MARK: - chain sections

    private var noRecordSection: some View {
        section(String(localized: "On chain")) {
            Text("No record yet").foregroundStyle(.secondary)
            caption(
                String(localized: """
                    The index has never seen this FID. That is normal for an identity that has \
                    not received or sent anything — the record appears with its first transaction.
                    """)
            )
        }
    }

    private var balanceSection: some View {
        section(String(localized: "Balance")) {
            row(String(localized: "Spendable")) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(Self.coins(freer?.balance) + " F")
                        .font(.body.monospacedDigit())
                    if let sats = freer?.balance {
                        caption(String(localized: "\(Self.grouped(sats)) satoshis, exactly"))
                    }
                }
            }
            row(String(localized: "Cash"), freer?.cash.map { String(localized: "\(Self.grouped($0)) UTXOs") })
            row(String(localized: "Received"), freer?.income.map { Self.coins($0) + " F" })
            row(String(localized: "Spent"), freer?.expend.map { Self.coins($0) + " F" })
        }
    }

    /// The numbers the bar compacts to "1.2k". Here they are whole.
    private var standingSection: some View {
        section(String(localized: "Standing")) {
            row("CD", freer?.cd.map(Self.grouped), note:
                String(localized: "Coin-days accumulated — the fuel most on-chain operations are priced in."))
            row("CDD", freer?.cdd.map(Self.grouped), note:
                String(localized: "Coin-days destroyed — how much of that fuel this FID has spent over its life."))
            row(String(localized: "Weight"), freer?.weight.map(Self.grouped), note:
                String(localized: """
                    This FID's share of the chain's total coin-days — \(String(WeightMethod.cdPercent))% CD, \
                    \(String(WeightMethod.cddPercent))% CDD, \(String(WeightMethod.reputationPercent))% reputation.
                    """))
            row(String(localized: "Reputation"), freer?.reputation.map(Self.grouped), note:
                String(localized: """
                    The CDD-weighted score others have carved about this FID. Good ratings add their \
                    coin-days, bad ones subtract them, so this can be negative.
                    """))
            row(String(localized: "Hot"), freer?.hot.map(Self.grouped), note:
                String(localized: "Coin-days spent rating this FID at all, whichever way. Attention, not approval."))
        }
    }

    private var recordSection: some View {
        section(String(localized: "Record")) {
            row(String(localized: "Born at height"), freer?.birthHeight.map(Self.grouped))
            row(String(localized: "Last active at height"), freer?.lastHeight.map(Self.grouped))
            row(String(localized: "Named"), freer?.nameTime.map(Self.chainTime))
            if let master = freer?.master ?? keyInfo?.master, !master.isEmpty {
                row(String(localized: "Master")) {
                    VStack(alignment: .leading, spacing: 2) {
                        CopyableText.elidingMiddle(
                            master, head: 10, tail: 10,
                            font: .system(.caption, design: .monospaced)
                        )
                        caption(String(localized: "The FID this one has published its prikey to."))
                    }
                }
            }
            if let guide = freer?.guide, !guide.isEmpty {
                row(String(localized: "Guide")) {
                    CopyableText.elidingMiddle(guide, head: 10, tail: 10, font: .caption)
                }
            }
            if let fee = freer?.noticeFee, !fee.isEmpty {
                row(String(localized: "Notice fee")) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("\(fee) F").monospacedDigit()
                        caption(isLive
                                ? String(localized: "What this FID charges to accept Cmail. Change it in Settings.")
                                : String(localized: "What this FID charges to accept Cmail — a Cmail to them pays it."))
                    }
                }
            }
        }
    }

    /// Where this FID tells the world it can be reached. The section
    /// that explains a whole class of silence — a DOCK nobody publishes
    /// is a DOCK nobody can deliver to.
    @ViewBuilder
    private var homeSection: some View {
        section(String(localized: "Home services")) {
            if let home = freer?.home, !home.isEmpty {
                ForEach(home.keys.sorted(), id: \.self) { key in
                    row(key) {
                        CopyableText(home[key] ?? "", font: .system(.caption, design: .monospaced))
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            } else {
                Text("None published").foregroundStyle(.secondary)
                caption(
                    isLive
                        ? String(localized: """
                            This FID carries no home map on chain, so nobody can look up where to reach it. \
                            Publish one from the Services pane if you want Cmail or chat to find you.
                            """)
                        : String(localized: """
                            This FID carries no home map on chain, so there is nowhere to look up for \
                            chat delivery. Cmail still reaches it — Cmail rests on the chain itself.
                            """)
                )
            }
        }
    }

    @ViewBuilder
    private var otherChainsSection: some View {
        let addrs = otherChainAddresses
        if !addrs.isEmpty {
            section(String(localized: "Other chains")) {
                ForEach(addrs, id: \.0) { name, value in
                    row(name) {
                        CopyableText(value, font: .system(.caption, design: .monospaced))
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
        }
    }

    private var otherChainAddresses: [(String, String)] {
        guard let f = freer else { return [] }
        return [
            ("Bitcoin", f.btcAddr), ("Bitcoin Cash", f.bchAddr),
            ("Ethereum", f.ethAddr), ("Litecoin", f.ltcAddr),
            ("Dogecoin", f.dogeAddr), ("Tron", f.trxAddr)
        ].compactMap { name, value in
            guard let value, !value.isEmpty else { return nil }
            return (name, value)
        }
    }

    // MARK: - ratings

    /// Who has said what about this FID, and how loudly.
    ///
    /// **Why the list and not just the score.** ``Freer/reputation`` is
    /// a running total, and a total cannot distinguish one whale's
    /// opinion from a hundred small agreeing ones. Each row here shows
    /// the coin-days behind it, which is the only honest measure of how
    /// much a given rating counted for.
    @ViewBuilder
    private var ratingsSection: some View {
        section(String(localized: "Ratings\(ratingsTotal.map { " (\($0))" } ?? "")")) {
            if ratingsLoading && ratings.isEmpty {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("Reading the history…").foregroundStyle(.secondary)
                }
            } else if let ratingsError {
                CopyableText(ratingsError)
                    .font(.caption)
                    .foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            } else if ratings.isEmpty {
                Text("Nobody has rated this FID").foregroundStyle(.secondary)
                caption(
                    String(localized: """
                        A rating is an on-chain act weighted by the coin-days it destroys, so it costs \
                        the rater something to make. Most FIDs have none.
                        """)
                )
            } else {
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(ratings) { item in
                        ratingRow(item)
                        if item.id != ratings.last?.id { Divider() }
                    }
                }
                if ratingsCursor != nil {
                    Button {
                        Task { await loadRatings(more: true) }
                    } label: {
                        if ratingsLoading {
                            ProgressView().controlSize(.small)
                        } else {
                            Text("Load older")
                        }
                    }
                    .buttonStyle(.link)
                    .disabled(ratingsLoading)
                }
            }
        }
    }

    @ViewBuilder
    private func ratingRow(_ item: RepuHist) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: item.kind == .good ? "hand.thumbsup.fill"
                            : item.kind == .bad ? "hand.thumbsdown.fill"
                            : "questionmark.circle")
                .foregroundStyle(item.kind == .good ? Color.green
                                 : item.kind == .bad ? Color.red : Color.secondary)
                .font(.caption)
                .padding(.top, 2)

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    if let rater = item.rater, !rater.isEmpty {
                        CopyableText.elidingMiddle(
                            rater, head: 8, tail: 8,
                            font: .system(.caption, design: .monospaced)
                        )
                        if rater == session.liveFid {
                            Text("you")
                                .font(.caption2)
                                .padding(.horizontal, 5).padding(.vertical, 1)
                                .background(Capsule().fill(Color.accentColor.opacity(0.18)))
                        }
                    }
                    Spacer(minLength: 6)
                    if let time = item.time {
                        Text(Self.chainTime(time))
                            .font(.caption2)
                            .foregroundStyle(.tertiary)
                    }
                }
                // The weight is the rating. Shown signed, because that
                // is exactly what it did to the score above.
                if let hot = item.hot {
                    Text(signedWeight(item, hot: hot))
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(item.kind == .bad ? Color.red : Color.secondary)
                }
                if let cause = item.cause, !cause.isEmpty {
                    Text(cause)
                        .font(.caption)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }

    private func signedWeight(_ item: RepuHist, hot: Int64) -> String {
        guard let kind = item.kind else {
            // A rate string outside the protocol's two: it burned the
            // coin-days but moved no score, and pretending otherwise
            // would misread the row.
            return String(localized: "\(Self.grouped(hot)) CDD — no score change")
        }
        let signed = kind == .good ? "+\(Self.grouped(hot))" : "−\(Self.grouped(hot))"
        return String(localized: "\(signed) reputation · \(Self.grouped(hot)) CDD")
    }

    @ViewBuilder
    private var groupSection: some View {
        if let ms = keyInfo?.multisig ?? freer?.multisig {
            section(String(localized: "Group")) {
                row(String(localized: "Signatures needed")) {
                    if let m = ms.m, let n = ms.n {
                        Text("\(m) of \(n)").monospacedDigit()
                    } else {
                        Text("Unknown").foregroundStyle(.secondary)
                    }
                }
                if let fids = ms.fids, !fids.isEmpty {
                    row(String(localized: "Members")) {
                        VStack(alignment: .leading, spacing: 3) {
                            ForEach(fids, id: \.self) { member in
                                HStack(spacing: 6) {
                                    CopyableText.elidingMiddle(
                                        member, head: 10, tail: 8,
                                        font: .system(.caption, design: .monospaced)
                                    )
                                    if member == session.mainFid {
                                        Text("you")
                                            .font(.caption2)
                                            .padding(.horizontal, 5).padding(.vertical, 1)
                                            .background(Capsule().fill(Color.accentColor.opacity(0.18)))
                                    }
                                }
                            }
                        }
                    }
                }
                if let script = ms.redeemScript, !script.isEmpty {
                    row(String(localized: "Redeem script")) {
                        VStack(alignment: .leading, spacing: 2) {
                            CopyableText.elidingMiddle(
                                script, head: 16, tail: 16,
                                font: .system(.caption2, design: .monospaced)
                            )
                            caption(String(localized: "Click to copy the whole script — a spend from this group is signed against it."))
                        }
                    }
                }
            }
        }
    }

    // MARK: - building blocks

    private func noteBanner(_ text: String) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
            CopyableText(text, font: .callout)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
            Button { rateNote = nil } label: {
                Image(systemName: "xmark.circle.fill")
            }
            .buttonStyle(.plain)
            .foregroundStyle(.secondary)
        }
        .padding(10)
        .background(RoundedRectangle(cornerRadius: 8).fill(Color.green.opacity(0.10)))
    }

    private func section<Content: View>(
        _ title: String, @ViewBuilder content: () -> Content
    ) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title)
                .font(.caption)
                .fontWeight(.semibold)
                .textCase(.uppercase)
                .tracking(0.5)
                .foregroundStyle(.secondary)
            VStack(alignment: .leading, spacing: 10) {
                content()
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: 8)
                    .fill(Color(NSColor.controlBackgroundColor))
            )
        }
    }

    private func row<Content: View>(
        _ label: String, @ViewBuilder content: () -> Content
    ) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(width: 150, alignment: .leading)
            content()
            Spacer(minLength: 0)
        }
    }

    /// A plain value row. Absent means the server said nothing about
    /// this field, which is not the same as zero — so the row is drawn
    /// with an em dash rather than dropped, and the page keeps its shape
    /// between one FID and the next.
    @ViewBuilder
    private func row(_ label: String, _ value: String?, note: String? = nil) -> some View {
        row(label) {
            VStack(alignment: .leading, spacing: 2) {
                Text(value ?? "—")
                    .monospacedDigit()
                    .foregroundStyle(value == nil ? .secondary : .primary)
                if let note {
                    caption(note)
                }
            }
        }
    }

    private func caption(_ text: String, warning: Bool = false) -> some View {
        Text(text)
            .font(.caption2)
            .foregroundStyle(warning ? Color.orange : Color.secondary)
            .fixedSize(horizontal: false, vertical: true)
    }

    // MARK: - format

    private var pubkeyHex: String? {
        if let data = keyInfo?.pubkey ?? contact?.pubkey {
            return data.map { String(format: "%02x", $0) }.joined()
        }
        // A watch-only entry may hold no pubkey locally; the chain
        // publishes one as soon as the FID has spent anything.
        guard let hex = freer?.pubkey, !hex.isEmpty else { return nil }
        return hex
    }

    private static func grouped(_ n: Int64) -> String {
        let f = NumberFormatter()
        f.numberStyle = .decimal
        return f.string(from: NSNumber(value: n)) ?? String(n)
    }

    /// Satoshis → coins at full precision. The bar bands and rounds
    /// these; a details page must not.
    private static func coins(_ satoshis: Int64?) -> String {
        guard let satoshis else { return "—" }
        let f = NumberFormatter()
        f.numberStyle = .decimal
        f.minimumFractionDigits = 0
        f.maximumFractionDigits = 8
        let value = Double(satoshis) / Double(Cash.satoshisPerBch)
        return f.string(from: NSNumber(value: value)) ?? "0"
    }

    /// Chain timestamps arrive as seconds in some records and
    /// milliseconds in others, and the wire does not say which. Anything
    /// past the year 2286 in seconds is milliseconds — no on-chain
    /// record predates the chain, so the ambiguity only runs one way.
    private static func chainTime(_ raw: Int64) -> String {
        let seconds = raw > 10_000_000_000 ? Double(raw) / 1000 : Double(raw)
        return stamp.string(from: Date(timeIntervalSince1970: seconds))
    }

    /// How many rating rows a page holds. Also the test for whether
    /// there are more — see ``loadRatings(more:)``.
    private static let ratingsPageSize = 25

    private static let stamp: DateFormatter = {
        let f = DateFormatter()
        f.dateStyle = .medium
        f.timeStyle = .short
        return f
    }()

    // MARK: - loading

    private func load() async {
        loading = true
        loadError = nil
        contact = (try? session.contacts.get(fid: fid)) ?? nil
        defer { loading = false }
        do {
            freer = try await session.directory.freer(byId: fid)
            fetchedAt = Date()
        } catch {
            loadError = String(localized: "Couldn't read the chain record — \(String(describing: error))")
        }
        await loadRatings(more: false)
    }

    /// The rating history, paged. Its own failure line rather than the
    /// page's: an FAPI that answers `freerByIds` but not `base.search`
    /// should cost this section, not the whole sheet.
    private func loadRatings(more: Bool) async {
        if ratingsLoading { return }
        ratingsLoading = true
        ratingsError = nil
        defer { ratingsLoading = false }
        do {
            let page = try await session.reputationService.received(
                by: fid,
                after: more ? ratingsCursor : nil,
                size: Self.ratingsPageSize
            )
            if more {
                ratings += page.ratings
            } else {
                ratings = page.ratings
            }
            ratingsTotal = page.total
            // A short page is the end of the walk, whatever cursor the
            // server hands back — offering "Load older" there would
            // fetch the same nothing again. Otherwise prefer the
            // server's own cursor: it matches the sort it actually used.
            ratingsCursor = page.ratings.count < Self.ratingsPageSize
                ? nil
                : (page.last ?? page.ratings.last?.cursor)
        } catch {
            ratingsError = String(localized: "Couldn't read the rating history — \(String(describing: error))")
        }
    }
}
