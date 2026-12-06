import SwiftUI
import FCDomain
import FCUI

/// Settings › Home: the main FID's prepaid account at each of its servers —
/// the BASE this Mac reads through, and the DOCK, DISK and CALL its home
/// names — with the balance, the price per KB and the KB that leaves.
///
/// **Nothing is paid by itself.** A balance is read only when asked
/// (Check), and Top up asks for an amount, then shows the payment in the
/// approval dialog with a note saying which server it is for, whether or
/// not "confirm before signing" is on. Android's Servers page does the same.
struct ServerAccountsSection: View {
    @Environment(AppState.self) private var appState
    let session: ActiveSession

    private struct Row: Identifiable, Equatable {
        let id: String          // "BASE", "DOCK", …
        let label: String
        let sid: String?
        let isBase: Bool
        let component: String
    }

    @State private var accounts: [String: ServerAccount] = [:]
    @State private var errors: [String: String] = [:]
    @State private var checking: Set<String> = []
    @State private var toppingUp: Row?
    @State private var outcome: String?

    private var home: [String: String] { appState.knownLiveFidInfo?.home ?? [:] }

    private var rows: [Row] {
        var out = [Row(id: "BASE", label: String(localized: "BASE (this Mac)"), sid: nil, isBase: true,
                       component: ServiceName.base)]
        // Only the main FID's servers bill the main FID.
        guard session.liveFid == session.mainFid else { return out }
        for (key, label, component) in [
            ("DOCK", String(localized: "Message server (DOCK)"), ServiceName.dock),
            ("DISK", String(localized: "File server (DISK)"), ServiceName.disk),
            ("CALL", String(localized: "Voice server (CALL)"), ServiceName.call),
        ] {
            guard let sid = HomeServiceResolver.extractSid(home[key]) else { continue }
            out.append(Row(id: key, label: label, sid: sid, isBase: false, component: component))
        }
        return out
    }

    var body: some View {
        ForEach(rows) { row in
            LabeledField(row.label, hint: errors[row.id]) {
                HStack(spacing: 8) {
                    if checking.contains(row.id) {
                        ProgressView().controlSize(.small)
                    } else if let summary = accounts[row.id]?.summary {
                        Text(summary).font(.callout.monospaced())
                    } else {
                        Text("Not checked").font(.callout).foregroundStyle(.secondary)
                    }
                    Spacer(minLength: 0)
                    Button(accounts[row.id] == nil ? "Check" : "Refresh") {
                        Task { await check(row) }
                    }
                    .disabled(checking.contains(row.id))
                    .help("Asks the server once; a small paid request.")
                    Button("Top up…") {
                        Task {
                            if accounts[row.id] == nil { await check(row) }
                            if accounts[row.id] != nil { toppingUp = row }
                        }
                    }
                    .disabled(session.liveFid != session.mainFid || checking.contains(row.id))
                }
            }
        }
        if let outcome {
            Text(outcome).font(.caption).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        Text("Each server bills your main FID by the KB. Nothing is paid without your approval.")
            .font(.caption).foregroundStyle(.secondary)
            .sheet(item: $toppingUp) { row in
                if let account = accounts[row.id] {
                    ServerTopUpSheet(label: row.label, account: account) { amount in
                        toppingUp = nil
                        Task { await pay(row, account: account, amount: amount) }
                    } onCancel: { toppingUp = nil }
                }
            }
    }

    private func check(_ row: Row) async {
        checking.insert(row.id)
        defer { checking.remove(row.id) }
        do {
            let url = row.isBase ? appState.baseConnection.map { "fudp://" + $0.service } : nil
            accounts[row.id] = try await session.serverAccount(
                sid: row.sid, url: url, isBase: row.isBase, component: row.component)
            errors[row.id] = nil
        } catch {
            errors[row.id] = "\(error)"
        }
    }

    private func pay(_ row: Row, account: ServerAccount, amount: Int64) async {
        var note = String(localized: "Top up \(row.label): \(account.displayName)")
        if let price = account.priceText { note += "\n" + String(localized: "Price: \(price)") }
        do {
            let result = try await session.payServer(account, amount: amount, note: note)
            outcome = String(localized: "Paid \(NoticeFee.coinString(satoshis: amount)) F, TX \(result.remoteTxid). The balance goes up once the server sees it.")
        } catch WalletService.Failure.declinedByUser {
            outcome = nil
        } catch {
            outcome = String(localized: "Top-up failed: \(String(describing: error))")
        }
    }
}

/// How much to pay a server: prefilled with 1000 KB at its price (or its
/// minimum payment), at most 1 F.
struct ServerTopUpSheet: View {
    let label: String
    let account: ServerAccount
    let onPay: (Int64) -> Void
    let onCancel: () -> Void

    @State private var amount = ""

    private var sats: Int64? {
        guard let s = NoticeFee.satoshis(coinString: amount), s > 0, s <= NoticeFee.defaultMaxPayingSats
        else { return nil }
        return s
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Top up \(label)").font(.headline)
            Text(account.displayName).font(.callout)
            if let dealer = account.dealer {
                LabeledField(String(localized: "Pays")) {
                    CopyableText.elidingMiddle(dealer, font: .callout.monospaced())
                }
            }
            LabeledField(String(localized: "Price")) {
                Text(account.priceText ?? String(localized: "Unknown")).font(.callout)
            }
            LabeledField(String(localized: "Amount (F)"), hint: String(localized: "At most 1 F. You review the transaction next.")) {
                TextField("", text: $amount).fieldInputStyle()
            }
            HStack {
                Spacer()
                Button("Cancel", role: .cancel, action: onCancel)
                Button("Continue…") { if let sats { onPay(sats) } }
                    .keyboardShortcut(.defaultAction)
                    .disabled(sats == nil || account.dealer == nil)
            }
        }
        .padding(20)
        .frame(width: 420)
        .onAppear { amount = NoticeFee.coinString(satoshis: account.suggestedTopUpSats) }
    }
}
