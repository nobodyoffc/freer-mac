import SwiftUI
import FCDomain
import FCUI

/// Settings › Servers — the same page as Android's Servers: this device's
/// BASE above the BASE carved on chain, then the DOCK, DISK and CALL the
/// home names, each with its balance, price and KB left.
///
/// What is changed for this device takes effect at once and is free; what
/// is changed on chain takes effect once "Carve home" lands, for every
/// device of yours, and costs a small fee.
struct ServersSettingsSection<DeviceBase: View>: View {
    @Environment(AppState.self) private var appState
    let session: ActiveSession
    /// Which server this device actually reads through, and the local
    /// override.
    @ViewBuilder let deviceBase: () -> DeviceBase

    private var carveBlocker: String? {
        IdentityCarve.blocker(session: session, info: appState.knownLiveFidInfo)
    }

    var body: some View {
        Section {
            Text("Changes on this device take effect at once; changes on chain take effect once carved.")
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            if let carveBlocker {
                CarveBlockerLabel(text: carveBlocker)
            }
        } header: {
            Text("Servers")
        } footer: {
            FoldingFooter(
                summary: "Where you read the chain and where people reach you.",
                details: "Your BASE is the server you read the chain through: once it is carved, every device of yours connects to it. Your DOCK holds messages while you're offline and your DISK keeps your files — until both are on the chain, nobody has anywhere to reach you. Each is a service id, so a server can move without anyone losing you. Each server bills your main FID by the KB; nothing is paid without your approval. Carving your home costs a small fee, and shows here once a block confirms it."
            )
        }
        // One Section per server, BASE among them.
        HomeCarveForm(session: session, deviceBase: AnyView(deviceBase()))
    }
}
