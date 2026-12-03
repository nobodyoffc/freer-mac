import Foundation
import CryptoKit
import LocalAuthentication
import os

/// Opens one vault with Touch ID or Face ID, as BIOMETRIC_UNLOCK_SPEC.md
/// describes. Shared by the Mac and iOS apps.
///
/// **How the key is held.** The vault's symkey is sealed (AES-GCM) under a
/// key agreed between a throwaway P-256 key and a Secure Enclave P-256 key
/// whose use needs a biometric match of the *current* enrollment
/// (`.biometryCurrentSet`). The enclave key never leaves the enclave; what
/// is stored is its encrypted handle, useless on any other device. Opening
/// therefore needs the enclave to agree, after a match — a "passed" flag is
/// never trusted. A Keychain item would do the same, but on the Mac it needs
/// a provisioning profile the Developer ID build does not carry; CryptoKit's
/// enclave keys do not.
///
/// The symkey that comes out is checked against the vault's verification
/// token before the vault opens, so a stale record can never open the wrong
/// vault or a vault with the wrong key.
public final class BiometricUnlock {

    /// The password is needed again this long after it was last typed for
    /// the enrolled vault.
    public static let passwordEvery: TimeInterval = 72 * 60 * 60
    /// Failed prompts in a row after which the record is deleted. The system
    /// itself allows several tries inside one prompt, so this is about the
    /// same number of mismatches as Android's 5.
    public static let maxFailedPrompts = 2

    public enum Outcome {
        case opened(ConfigureSession)
        /// The user closed the prompt or chose the password.
        case cancelled
        case failed(Failure)
    }

    public enum Failure: Error {
        /// Fingerprints or faces changed; the record is gone.
        case invalidated
        /// Too many failed prompts; the record is gone.
        case tooManyFailures
        /// The system locked biometrics out; the record stays.
        case lockout
        /// Anything else; the record is gone when it can never work again.
        case unavailable
    }

    struct Record: Codable {
        var vaultId: String
        /// `SecureEnclave.P256.KeyAgreement.PrivateKey.dataRepresentation`.
        var enclaveKey: Data
        var ephemeralPublicKey: Data
        /// `AES.GCM.SealedBox.combined` of the symkey, AAD = vault id.
        var sealed: Data
        /// The biometric enrollment the record was made under.
        var domainState: Data?
        var passwordAt: Date
        var bootId: String
        var failedPrompts: Int
    }

    private let fileUrl: URL
    /// Why a record was deleted or not offered: Console, subsystem `fc.freer`.
    static let log = Logger(subsystem: "fc.freer", category: "BiometricUnlock")
    private static let hkdfSalt = Data("freer.biometric.v1".utf8)

    public convenience init(manager: ConfigureManager) {
        self.init(baseDirectory: manager.baseDirectory)
    }

    init(baseDirectory: URL) {
        fileUrl = baseDirectory.appendingPathComponent("biometric_unlock.json")
    }

    // MARK: - state

    /// Whether this device can enroll: a Secure Enclave and an enrolled
    /// Touch ID / Face ID.
    public static var deviceSupports: Bool { support() == .ok }

    public enum Support: Equatable {
        case ok
        /// Too many unrecognised fingers anywhere on the device: the system
        /// turns biometrics off until the device password is typed.
        case lockedOut
        /// Present but not usable now (lid closed, sensor busy).
        case temporarilyUnavailable
        /// No Secure Enclave, or nothing enrolled: the record can never open.
        case gone
    }

    public static func support() -> Support {
        guard SecureEnclave.isAvailable else { return .gone }
        var error: NSError?
        if LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) {
            return .ok
        }
        let code = error.map { LAError.Code(rawValue: $0.code) } ?? nil
        log.notice("canEvaluatePolicy failed: \(error?.code ?? 0, privacy: .public) \(error?.localizedDescription ?? "", privacy: .public)")
        switch code {
        case .biometryNotEnrolled: return .gone
        case .biometryLockout: return .lockedOut
        default: return .temporarilyUnavailable
        }
    }

    /// "Touch ID", "Face ID" or "Optic ID", for labels.
    public static var biometryName: String {
        let context = LAContext()
        var error: NSError?
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
        switch context.biometryType {
        case .faceID: return "Face ID"
        case .opticID: return "Optic ID"
        default: return "Touch ID"
        }
    }

    public func isEnrolled(vaultId: String) -> Bool {
        load()?.vaultId == vaultId
    }

    /// The vault the password screen may offer biometric for, or nil.
    /// Deletes a record that can never be used again; keeps one that only
    /// waits for the password after a restart or after ``passwordEvery``.
    public func offerableVaultId(manager: ConfigureManager) -> String? {
        guard let record = load() else { return nil }
        guard (try? manager.find(passwordName: record.vaultId)) != nil else {
            disable(reason: "the enrolled vault is gone")
            return nil
        }
        switch Self.support() {
        case .ok: break
        case .gone:
            disable(reason: "no Secure Enclave or no biometric enrolled")
            return nil
        case .temporarilyUnavailable, .lockedOut:
            Self.log.notice("not offered: biometric unavailable right now")
            return nil
        }
        guard record.bootId == Self.currentBootId() else {
            Self.log.notice("not offered: restarted since the password was typed")
            return nil
        }
        let since = Date().timeIntervalSince(record.passwordAt)
        // A clock set back must not stretch the window.
        guard since >= 0, since < Self.passwordEvery else {
            Self.log.notice("not offered: password window over")
            return nil
        }
        return record.vaultId
    }

    /// After the password opened `vaultId`: restart the 72-hour and
    /// per-boot windows.
    public func onPasswordUnlock(vaultId: String) {
        guard var record = load(), record.vaultId == vaultId else { return }
        record.passwordAt = Date()
        record.bootId = Self.currentBootId()
        record.failedPrompts = 0
        save(record)
    }

    public func onVaultRemoved(vaultId: String) {
        if isEnrolled(vaultId: vaultId) { disable(reason: "vault removed") }
    }

    /// Deletes the record, and with it the only handle to the enclave key.
    public func disable() { disable(reason: "turned off") }

    func disable(reason: String) {
        if FileManager.default.fileExists(atPath: fileUrl.path) {
            Self.log.notice("record deleted: \(reason, privacy: .public)")
        }
        try? FileManager.default.removeItem(at: fileUrl)
    }

    // MARK: - enroll

    /// Seals the open vault's symkey behind a new enclave key, after a
    /// biometric prompt that proves the key can be used. Replaces any earlier
    /// record, whatever vault it was for, without saying so (the spec explains
    /// why). The caller must have checked the vault's password first.
    public func enroll(session: ConfigureSession, reason: String, fallbackTitle: String) async -> Result<Void, Failure> {
        guard Self.deviceSupports else { return .failure(.unavailable) }
        let symkey: Data
        do { symkey = try session.symkey() } catch { return .failure(.unavailable) }
        let vaultId = session.passwordName
        disable(reason: "replaced by a new enrollment")

        let context = LAContext()
        context.localizedFallbackTitle = fallbackTitle
        do {
            guard try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics,
                                                   localizedReason: reason) else {
                return .failure(.unavailable)
            }
        } catch {
            Self.log.notice("enroll prompt ended: \(String(describing: error), privacy: .public)")
            return Self.isCancel(error) ? .failure(.unavailable) : .failure(Self.failure(of: error))
        }

        do {
            var acError: Unmanaged<CFError>?
            guard let access = SecAccessControlCreateWithFlags(
                nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                [.privateKeyUsage, .biometryCurrentSet], &acError) else {
                return .failure(.unavailable)
            }
            let enclaveKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(
                accessControl: access, authenticationContext: context)
            let ephemeral = P256.KeyAgreement.PrivateKey()
            let key = try Self.wrappingKey(
                ephemeral.sharedSecretFromKeyAgreement(with: enclaveKey.publicKey), vaultId: vaultId)
            let box = try AES.GCM.seal(symkey, using: key, authenticating: Data(vaultId.utf8))
            guard let sealed = box.combined else { return .failure(.unavailable) }

            let record = Record(
                vaultId: vaultId,
                enclaveKey: enclaveKey.dataRepresentation,
                ephemeralPublicKey: ephemeral.publicKey.rawRepresentation,
                sealed: sealed,
                domainState: Self.domainState(context),
                passwordAt: Date(),
                bootId: Self.currentBootId(),
                failedPrompts: 0)

            // Open it once, with the match just made, so a record that could
            // not open is never kept.
            guard let back = try? Self.open(record, context: context), back == symkey else {
                Self.log.error("enroll failed: the new record did not open")
                return .failure(.unavailable)
            }
            guard save(record) else {
                Self.log.error("enroll failed: the record could not be saved")
                return .failure(.unavailable)
            }
            Self.log.notice("enrolled")
            return .success(())
        } catch {
            Self.log.error("enroll failed: \(String(describing: error), privacy: .public)")
            return .failure(.unavailable)
        }
    }

    // MARK: - unlock

    /// Shows the prompt and opens the enrolled vault. Call only after
    /// ``offerableVaultId(manager:)`` returned it.
    public func unlock(manager: ConfigureManager, reason: String, fallbackTitle: String) async -> Outcome {
        guard var record = load() else { return .failed(.unavailable) }

        let context = LAContext()
        context.localizedFallbackTitle = fallbackTitle
        do {
            guard try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics,
                                                   localizedReason: reason) else {
                return .failed(.unavailable)
            }
        } catch {
            Self.log.notice("unlock prompt ended: \(String(describing: error), privacy: .public)")
            if Self.isCancel(error) { return .cancelled }
            let failure = Self.failure(of: error)
            if failure == .unavailable, (error as? LAError)?.code == .authenticationFailed {
                record.failedPrompts += 1
                if record.failedPrompts >= Self.maxFailedPrompts {
                    disable(reason: "too many failed prompts")
                    return .failed(.tooManyFailures)
                }
                save(record)
                return .failed(.unavailable)
            }
            return .failed(failure)
        }

        // A changed enrollment kills the enclave key; say so plainly.
        if let enrolled = record.domainState, let now = Self.domainState(context), enrolled != now {
            disable(reason: "biometric enrollment changed")
            return .failed(.invalidated)
        }

        let symkey: Data
        do {
            symkey = try Self.open(record, context: context)
        } catch {
            disable(reason: "enclave key would not open: \(error)")
            return .failed(.invalidated)
        }

        do {
            let session = try await Task.detached(priority: .userInitiated) { [vaultId = record.vaultId] in
                try manager.openConfigure(passwordName: vaultId, symkey: symkey)
            }.value
            record.failedPrompts = 0
            save(record)
            return .opened(session)
        } catch {
            disable(reason: "symkey did not open the vault: \(error)")
            return .failed(.unavailable)
        }
    }

    // MARK: - crypto

    private static func open(_ record: Record, context: LAContext) throws -> Data {
        let enclaveKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(
            dataRepresentation: record.enclaveKey, authenticationContext: context)
        let ephemeralPublic = try P256.KeyAgreement.PublicKey(rawRepresentation: record.ephemeralPublicKey)
        let key = try wrappingKey(enclaveKey.sharedSecretFromKeyAgreement(with: ephemeralPublic),
                                  vaultId: record.vaultId)
        let box = try AES.GCM.SealedBox(combined: record.sealed)
        return try AES.GCM.open(box, using: key, authenticating: Data(record.vaultId.utf8))
    }

    private static func wrappingKey(_ secret: SharedSecret, vaultId: String) throws -> SymmetricKey {
        secret.hkdfDerivedSymmetricKey(using: SHA256.self, salt: hkdfSalt,
                                       sharedInfo: Data(vaultId.utf8), outputByteCount: 32)
    }

    /// The biometric enrollment, as of the last evaluation of `context`.
    private static func domainState(_ context: LAContext) -> Data? {
        if #available(macOS 15.0, iOS 18.0, *) {
            return context.domainState.biometry.stateHash
        }
        return context.evaluatedPolicyDomainState
    }

    // MARK: - errors

    private static func isCancel(_ error: Error) -> Bool {
        guard let code = (error as? LAError)?.code else { return false }
        return code == .userCancel || code == .userFallback || code == .systemCancel
            || code == .appCancel
    }

    private static func failure(of error: Error) -> Failure {
        switch (error as? LAError)?.code {
        case .biometryLockout: return .lockout
        default: return .unavailable
        }
    }

    // MARK: - storage

    private func load() -> Record? {
        guard let data = try? Data(contentsOf: fileUrl) else { return nil }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .millisecondsSince1970
        return try? decoder.decode(Record.self, from: data)
    }

    @discardableResult
    private func save(_ record: Record) -> Bool {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .millisecondsSince1970
        do {
            let data = try encoder.encode(record)
            try FileManager.default.createDirectory(at: fileUrl.deletingLastPathComponent(),
                                                    withIntermediateDirectories: true)
            try data.write(to: fileUrl, options: [.atomic, .completeFileProtection])
            // The enclave key never leaves this device, so a backed-up copy
            // could never open anything.
            var url = fileUrl
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try? url.setResourceValues(values)
            return true
        } catch {
            return false
        }
    }

    /// Changes on every restart: the kernel's boot time.
    static func currentBootId() -> String {
        var boottime = timeval()
        var size = MemoryLayout<timeval>.size
        var mib: [Int32] = [CTL_KERN, KERN_BOOTTIME]
        if sysctl(&mib, 2, &boottime, &size, nil, 0) == 0 {
            return "t:\(boottime.tv_sec)"
        }
        return "t:unknown"
    }
}
