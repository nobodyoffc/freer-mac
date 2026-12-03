import SwiftUI
import FCDomain

/// Settings → Security: turns Touch ID / Face ID unlock on or off for the
/// open vault (BIOMETRIC_UNLOCK_SPEC.md, "Turning it on and off"). On needs
/// the warning, the vault's password and a match; off needs only a confirm.
struct BiometricUnlockRow: View {
    @Environment(AppState.self) private var appState

    @State private var enrolled = false
    /// Read when the row is made: an empty view never appears, so this
    /// cannot wait for `onAppear`.
    @State private var support = BiometricUnlock.support()
    @State private var working = false
    @State private var message: String?
    @State private var showWarning = false
    @State private var showPassword = false
    @State private var showTurnOff = false
    @State private var password = ""

    private var name: String { BiometricUnlock.biometryName }

    var body: some View {
        Group {
            if support != .gone || enrolled {
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text("\(name) unlock")
                        Spacer()
                        if working { ProgressView().controlSize(.small) }
                        if enrolled {
                            Label("On", systemImage: "checkmark.circle.fill")
                                .foregroundStyle(.green)
                                .font(.callout)
                            Button("Turn off") { showTurnOff = true }
                                .disabled(working)
                        } else {
                            Button("Turn on…") { showWarning = true }
                                .disabled(working || support != .ok)
                        }
                    }
                    if support == .lockedOut {
                        Text("\(name) is locked after too many tries. Lock this device and unlock it with its own password, then come back.")
                            .font(.callout).foregroundStyle(.orange)
                    } else if support == .temporarilyUnavailable {
                        Text("\(name) can't be used right now.")
                            .font(.callout).foregroundStyle(.secondary)
                    }
                    if let message {
                        Text(message).font(.callout).foregroundStyle(.secondary)
                    }
                }
            }
        }
        .onAppear(perform: refresh)
        .alert("Turn on \(name) unlock?", isPresented: $showWarning) {
            Button("Continue") { password = ""; showPassword = true }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Anyone who can hold this device to your finger or face can open this vault.\n\nOnly one vault on this device can use biometric unlock. Turning it on here turns it off for any other vault.\n\nIf you keep more than one vault, a vault with biometric unlock is no longer hidden: the password screen offers it for this vault.\n\nThe password is still needed after a restart, every 3 days, and for backing up keys.")
        }
        .alert("Enter this vault's password", isPresented: $showPassword) {
            SecureField("Password", text: $password)
            Button("Turn on") { Task { await turnOn() } }
            Button("Cancel", role: .cancel) { password = "" }
        }
        .alert("Turn off \(name) unlock?", isPresented: $showTurnOff) {
            Button("Turn off", role: .destructive) {
                BiometricUnlock(manager: appState.manager).disable()
                message = String(localized: "\(name) unlock is off.")
                refresh()
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("You will open the vault with the password only.")
        }
    }

    private func refresh() {
        support = BiometricUnlock.support()
        guard let cs = appState.configureSession else { enrolled = false; return }
        enrolled = BiometricUnlock(manager: appState.manager).isEnrolled(vaultId: cs.passwordName)
    }

    @MainActor
    private func turnOn() async {
        let typed = Data(password.utf8)
        password = ""
        guard let cs = appState.configureSession, !typed.isEmpty else { return }
        working = true
        defer { working = false; refresh() }
        // A full Argon2id run: off the main thread.
        let verified = await Task.detached(priority: .userInitiated) { cs.verifyPassword(typed) }.value
        guard verified else {
            message = String(localized: "Incorrect password.")
            return
        }
        // The vault the password was checked against must still be the open one.
        guard appState.configureSession === cs else { return }
        let result = await BiometricUnlock(manager: appState.manager).enroll(
            session: cs,
            reason: String(localized: "Turn on \(name) unlock for this vault"),
            fallbackTitle: String(localized: "Cancel"))
        switch result {
        case .success:
            message = String(localized: "\(name) unlock is on for this vault.")
        case .failure(let failure):
            message = AppState.biometricMessage(failure, name: name)
        }
    }
}
