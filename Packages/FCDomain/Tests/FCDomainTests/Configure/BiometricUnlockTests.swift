import XCTest
import FCCore
@testable import FCDomain

/// The parts of biometric unlock that do not need a finger: opening a vault
/// with a symkey in hand, and the record's lifecycle. The Secure Enclave
/// prompt itself is tried on a device.
final class BiometricUnlockTests: XCTestCase {

    private var baseDir: URL!

    override func setUpWithError() throws {
        baseDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("BiometricUnlockTests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: baseDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        if let baseDir { try? FileManager.default.removeItem(at: baseDir) }
    }

    func testOpenWithTheVaultsOwnSymkey() throws {
        let mgr = try ConfigureManager(baseDirectory: baseDir)
        let created = try mgr.createConfigure(password: Data("pw-a".utf8), kdfKind: .legacySha256)
        let symkey = try created.symkey()

        let reopened = try mgr.openConfigure(passwordName: created.passwordName, symkey: symkey)
        XCTAssertEqual(reopened.passwordName, created.passwordName)
    }

    func testAnotherVaultsSymkeyIsRefused() throws {
        let mgr = try ConfigureManager(baseDirectory: baseDir)
        let a = try mgr.createConfigure(password: Data("pw-a".utf8), kdfKind: .legacySha256)
        let b = try mgr.createConfigure(password: Data("pw-b".utf8), kdfKind: .legacySha256)

        XCTAssertThrowsError(try mgr.openConfigure(passwordName: a.passwordName, symkey: try b.symkey()))
        XCTAssertThrowsError(try mgr.openConfigure(passwordName: a.passwordName, symkey: Data(count: 32)))
    }

    func testNothingIsOfferedWithoutARecord() throws {
        let mgr = try ConfigureManager(baseDirectory: baseDir)
        let unlock = BiometricUnlock(manager: mgr)
        XCTAssertNil(unlock.offerableVaultId(manager: mgr))
        XCTAssertFalse(unlock.isEnrolled(vaultId: "abcdef"))
    }

    func testBootIdIsStable() {
        XCTAssertEqual(BiometricUnlock.currentBootId(), BiometricUnlock.currentBootId())
        XCTAssertNotEqual(BiometricUnlock.currentBootId(), "t:unknown")
    }
}
