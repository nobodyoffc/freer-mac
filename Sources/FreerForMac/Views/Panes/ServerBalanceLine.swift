import SwiftUI
import FCDomain
import FCUI

/// One server's account under its row in Settings › Servers: balance,
/// price per KB and KB left, with Check and Top up.
///
/// **Nothing is paid by itself.** The balance is read only when Check is
/// clicked (one small paid request), and Top up asks for an amount, then
/// shows the payment in the approval dialog with a note naming the server,
/// whether or not "confirm before signing" is on — as Android's Servers
/// page does.
struct ServerBalanceLine: View {
    @Environment(AppState.self) private var appState
    let session: ActiveSession
    let label: String
    let sid: String?
    let isBase: Bool
    let component: String

    @State private var account: ServerAccount?
    @State private var error: String?
    @State private var checking = false
    @State private var toppingUp = false
    @State private var outcome: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 8) {
                if checking {
                    ProgressView().controlSize(.small)
                } else if let summary = account?.summary {
                    Text(summary).font(.callout.monospaced())
                } else {
                    Text("Balance not checked").font(.callout).foregroundStyle(.secondary)
                }
                Spacer(minLength: 0)
                Button(account == nil ? "Check" : "Refresh") {
                    Task { await check() }
                }
                .disabled(checking)
                .help("Asks the server once; a small paid request.")
                Button("Top up…") {
                    Task {
                        if account == nil { await check() }
                        if account != nil { toppingUp = true }
                    }
                }
                .disabled(session.liveFid != session.mainFid || checking)
            }
            if let error {
                Text(error).font(.caption).foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let outcome {
                Text(outcome).font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .sheet(isPresented: $toppingUp) {
            if let account {
                ServerTopUpSheet(label: label, account: account) { amount in
                    toppingUp = false
                    Task { await pay(account: account, amount: amount) }
                } onCancel: { toppingUp = false }
            }
        }
    }

    private func check() async {
        checking = true
        defer { checking = false }
        do {
            let url = isBase ? appState.baseConnection.map { "fudp://" + $0.service } : nil
            account = try await session.serverAccount(sid: sid, url: url, isBase: isBase, component: component)
            error = nil
        } catch {
            self.error = "\(error)"
        }
    }

    private func pay(account: ServerAccount, amount: Int64) async {
        var note = String(localized: "Top up \(label): \(account.displayName)")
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
