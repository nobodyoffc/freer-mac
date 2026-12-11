import SwiftUI
import FCDomain
import FCUI

/// A CALL relay whose account this device's FID pays (VOICE_SPEC §7.5) and
/// that refused, warned or removed it for want of balance: the caller of a
/// 1:1 call, or the FID that created a meeting.
struct RelayTopUpTarget: Equatable, Sendable {
    let url: String
    let sid: String?
}

/// Top up the payer's account at a call relay: reads the balance once, asks
/// how much in ``ServerTopUpSheet``, then shows the payment in the approval
/// dialog, as Settings › Servers does. Never pays by itself.
///
/// The relay bills the FID the call was made as; a top-up is paid from the
/// main FID, so it is offered only while that is the one in use.
struct RelayTopUpButton: View {
    let session: ActiveSession
    let target: RelayTopUpTarget

    @State private var account: ServerAccount?
    @State private var checking = false
    @State private var toppingUp = false
    @State private var error: String?
    @State private var outcome: String?

    private var label: String { String(localized: "Call relay") }
    private var canPay: Bool { session.liveFid == session.mainFid }

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 8) {
                Button("Top up…") {
                    Task {
                        if account == nil { await check() }
                        if account != nil { toppingUp = true }
                    }
                }
                .disabled(!canPay || checking)
                .help(canPay ? String(localized: "Pay the call relay, so calls through it go on")
                             : String(localized: "Switch to the main FID to top up: the relay bills the FID in use"))
                if checking {
                    ProgressView().controlSize(.small)
                } else if let summary = account?.summary {
                    Text(summary).font(.caption.monospaced()).foregroundStyle(.secondary)
                        .lineLimit(1).truncationMode(.middle)
                }
            }
            if let error {
                CopyableText(error).font(.caption).foregroundStyle(.red)
            }
            if let outcome {
                CopyableText(outcome).font(.caption).foregroundStyle(.secondary)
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
            account = try await session.serverAccount(sid: target.sid, url: target.url, component: ServiceName.call)
            error = nil
        } catch {
            self.error = String(localized: "Could not read the balance at the call relay: \(String(describing: error))")
        }
    }

    private func pay(account: ServerAccount, amount: Int64) async {
        var note = String(localized: "Top up \(label): \(account.displayName)")
        if let price = account.priceText { note += "\n" + String(localized: "Price: \(price)") }
        do {
            let result = try await session.payServer(account, amount: amount, note: note)
            outcome = String(localized: "Paid \(NoticeFee.coinString(satoshis: amount)) F, TX \(result.remoteTxid). The relay credits it once it sees the payment; then try again.")
            error = nil
        } catch WalletService.Failure.declinedByUser {
            outcome = nil
        } catch {
            outcome = String(localized: "Top-up failed: \(String(describing: error))")
        }
    }
}
