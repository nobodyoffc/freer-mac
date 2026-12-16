import SwiftUI
import FCDomain

/// Asks, over whatever is on screen, to top up a server whose balance is
/// spent or running low — BASE, a DOCK, a DISK — as Android's
/// `RechargeNotifier` does. One server at a time; Later puts it off for
/// ``ServerBalanceWatch/askCooldown``. Top up opens ``DockTopUpSheet``,
/// which pays even a server that already refuses everything, from the
/// cashes it offers with its 402. Nothing is paid without the approval
/// dialog.
struct ServerTopUpAsker: ViewModifier {
    @Environment(AppState.self) private var appState
    @State private var paying: ServerTopUpAsk?

    private var asking: ServerTopUpAsk? {
        guard appState.route == .home, appState.activeSession != nil, paying == nil,
              // Only a wallet known to hold FCH is asked: see AppState.liveFidHasFch.
              appState.liveFidHasFch == true else { return nil }
        return appState.serverAsks.first
    }

    func body(content: Content) -> some View {
        content
            .alert(
                String(localized: "Server balance low"),
                isPresented: Binding(get: { asking != nil }, set: { _ in }),
                presenting: asking
            ) { ask in
                Button("Top up…") {
                    appState.dismissServerAsk(ask.ask.url)
                    paying = ask
                }
                Button("Later", role: .cancel) { appState.dismissServerAsk(ask.ask.url) }
            } message: { ask in
                Text(message(ask))
            }
            .sheet(item: $paying) { ask in
                if let session = appState.activeSession {
                    DockTopUpSheet(session: session, unpaid: appState.unpaidEntry(for: ask.ask), server: ask.name,
                                   onClose: { paying = nil })
                }
            }
    }

    private func message(_ ask: ServerTopUpAsk) -> String {
        if ask.ask.paymentRequired {
            return String(localized: "\(ask.name) refuses every request: your prepaid balance there is spent. Top it up to use it again.")
        }
        let balance = ask.ask.balance.map { NoticeFee.coinString(satoshis: $0) } ?? "?"
        return String(localized: "Your prepaid balance at \(ask.name) is low (\(balance) F). Once it and the server's credit are spent, it refuses every request.")
    }
}
