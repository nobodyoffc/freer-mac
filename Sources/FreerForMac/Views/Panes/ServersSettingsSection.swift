import SwiftUI
import FCDomain
import FCUI

/// Settings › Servers — the same page as Android's Servers: one card per
/// server, BASE first (this device's choice above the one carved on
/// chain), then the DOCK, DISK and CALL the home names, each with its
/// balance, price and KB left and a note on what it is for.
struct ServersSettingsSection<DeviceBase: View>: View {
    let session: ActiveSession
    /// Which server this device actually reads through, and the local
    /// override.
    @ViewBuilder let deviceBase: () -> DeviceBase

    var body: some View {
        HomeCarveForm(session: session, deviceBase: AnyView(deviceBase()))
    }
}
