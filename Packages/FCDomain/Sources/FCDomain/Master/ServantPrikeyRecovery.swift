import Foundation
import FCCore

/// Getting a servant's prikey back from its on-chain master declaration —
/// the port of Android's `ServantPrikeyRecovery`.
///
/// A servant's FEIP6 Master carve holds its own prikey encrypted to the
/// master's pubkey (`cipherPriKey`). Whoever holds the master's prikey can
/// therefore recover the servant's, check it really is that servant's, and
/// keep it like any other key.
///
/// **Where the declaration is read.** `freer_history` first; failing that, the
/// servant's own OP_RETURNs. The history can miss a declaration the parser did
/// apply: a FeipParser new parse over a `freer` index that still had each
/// master judged every declaration "already set" and dropped its record. The
/// OP_RETURNs are the chain itself, and only the servant can have signed them;
/// the decrypted key is checked against the servant FID either way.
public enum MasterDeclarationLookup: Sendable, Equatable {
    /// The newest declaration naming the expected master.
    case found(cipherPriKey: String)
    /// The servant declared, but to this other master.
    case otherMaster(String)
    /// No declaration by the servant at all.
    case none
}

extension DirectoryService {

    /// The newest master declaration by `servant` naming `master`.
    public func masterDeclaration(
        servant: String,
        master: String,
        timeoutMs: Int = 15_000
    ) async throws -> MasterDeclarationLookup {
        var other: String?

        // A failed history read is not the end: the OP_RETURNs can still answer.
        if let records = try? await searchRecords([
            "entity": "freer_history",
            "query": ["terms": ["fields": ["sn"], "values": [MasterFeip.sn]]],
            "filter": ["terms": ["fields": ["signer"], "values": [servant]]],
            "sort": [["field": "height", "order": "desc"]],
            "size": "50",
        ], timeoutMs: timeoutMs) {
            for record in records {
                let named = record["master"] as? String
                if named == master, let cipher = Self.nonBlank(record["cipherPrikey"]) {
                    return .found(cipherPriKey: cipher)
                }
                if other == nil, let named, named != master { other = named }
            }
        }

        let opReturns = try await searchRecords([
            "entity": "opreturn",
            "filter": ["terms": ["fields": ["signer"], "values": [servant]]],
            "sort": [["field": "height", "order": "desc"]],
            "size": String(Self.opReturnScan),
        ], timeoutMs: timeoutMs)
        for record in opReturns {
            guard let data = Self.masterOp(in: record["opReturn"] as? String) else { continue }
            let named = data["master"] as? String
            if named == master, let cipher = Self.nonBlank(data["cipherPriKey"]) {
                return .found(cipherPriKey: cipher)
            }
            if other == nil, let named, named != master { other = named }
        }
        return other.map { .otherMaster($0) } ?? .none
    }

    /// OP_RETURNs read back, newest first, when looking past the history.
    static let opReturnScan = 500

    /// The `data` of a FEIP6 Master op carrying the protocol's promise, or nil.
    static func masterOp(in text: String?) -> [String: Any]? {
        guard let text, text.contains("Master"),
              let json = try? JSONSerialization.jsonObject(with: Data(text.utf8)),
              let op = json as? [String: Any],
              (op["type"] as? String)?.uppercased() == "FEIP",
              op["sn"] as? String == MasterFeip.sn,
              let data = op["data"] as? [String: Any],
              data["promise"] as? String == MasterFeip.promise
        else { return nil }
        return data
    }

    private static func nonBlank(_ value: Any?) -> String? {
        guard let s = value as? String,
              !s.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return nil }
        return s
    }

    /// One `base.search` page as raw records; a 404 is an empty page.
    private func searchRecords(_ fcdsl: [String: Any], timeoutMs: Int) async throws -> [[String: Any]] {
        let body = try JSONSerialization.data(withJSONObject: fcdsl, options: [.sortedKeys])
        let reply = try await fapi.call(
            api: "base.search",
            params: nil, fcdsl: body, binary: nil,
            sid: nil, via: nil, maxCost: nil,
            timeoutMs: timeoutMs
        )
        let resp = reply.response
        if let code = resp.code, code != 0 {
            if code == 404 { return [] }
            throw Failure.fapiNonZeroCode(api: "base.search", code: code, message: resp.message)
        }
        guard let data = resp.data,
              let records = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]]
        else { return [] }
        return records
    }
}

extension ActiveSession {

    public enum ServantRecoveryFailure: Error, CustomStringConvertible {
        case notRegistered(fid: String)
        case noMaster(fid: String)
        case masterKeyNotHere(master: String, cipher: String)
        case noDeclaration(fid: String)
        case declaredToOther(declared: String, expected: String)
        case undecryptable
        case wrongKey(expected: String, got: String)

        public var description: String {
            switch self {
            case .notRegistered(let fid):
                return String(localized: "\(fid) is not one of this vault's identities.")
            case .noMaster(let fid):
                return String(localized: "\(fid) has no master yet.")
            case .masterKeyNotHere(let master, _):
                return String(localized: "The prikey of the master \(master) is not in this vault, so the servant's prikey cannot be decrypted here.")
            case .noDeclaration(let fid):
                return String(localized: "No master declaration by \(fid) was found on the chain.")
            case .declaredToOther(let declared, let expected):
                return String(localized: "This FID declared \(declared) as its master, not \(expected).")
            case .undecryptable:
                return String(localized: "The master's prikey could not decrypt the declaration's cipher.")
            case .wrongKey(let expected, let got):
                return String(localized: "The decrypted key belongs to \(got), not \(expected).")
            }
        }
    }

    /// Recover `fid`'s prikey from its master declaration, store it on its entry,
    /// and add it to this vault's main FIDs so the chooser offers it at unlock.
    ///
    /// - Returns: whether it was added as a main (false: it already was one).
    @discardableResult
    public func recoverServantPrikey(fid: String) async throws -> Bool {
        guard var info = setting.keyInfoMap[fid] else {
            throw ServantRecoveryFailure.notRegistered(fid: fid)
        }
        guard let master = info.master?.trimmingCharacters(in: .whitespacesAndNewlines),
              !master.isEmpty else {
            throw ServantRecoveryFailure.noMaster(fid: fid)
        }

        let cipher: String
        switch try await directory.masterDeclaration(servant: fid, master: master) {
        case .found(let c): cipher = c
        case .otherMaster(let declared):
            throw ServantRecoveryFailure.declaredToOther(declared: declared, expected: master)
        case .none:
            throw ServantRecoveryFailure.noDeclaration(fid: fid)
        }

        var masterPrikey = try masterPrikey(of: master, cipher: cipher)
        defer { masterPrikey.resetBytes(in: 0 ..< masterPrikey.count) }

        var servantPrikey: Data
        do {
            servantPrikey = try AsyOneWayCipher.decrypt(cipherString: cipher, privkey: masterPrikey)
        } catch {
            throw ServantRecoveryFailure.undecryptable
        }
        defer { servantPrikey.resetBytes(in: 0 ..< servantPrikey.count) }

        let got: String
        do {
            got = try FchAddress(publicKey: Secp256k1.publicKey(fromPrivateKey: servantPrikey)).fid
        } catch {
            throw ServantRecoveryFailure.undecryptable
        }
        guard got == fid else { throw ServantRecoveryFailure.wrongKey(expected: fid, got: got) }

        // Its own entry first, keeping its label, kind and master.
        let symkey: Data
        do { symkey = try configureSession.symkey() } catch { throw Failure.underlying(error) }
        let keyed = try KeyInfo.make(
            fromPrivkey: servantPrikey, symkey: symkey,
            label: info.label, kind: info.kind, master: info.master
        )
        info.pubkey = keyed.pubkey
        info.prikeyCipher = keyed.prikeyCipher
        try addSubIdentity(info)

        // Then the vault's mains, so it can be chosen at unlock with the same password.
        do {
            try configureSession.addMain(privkey: servantPrikey, label: info.label)
            return true
        } catch ConfigureSession.Failure.mainAlreadyExists(_) {
            return false
        } catch {
            throw Failure.underlying(error)
        }
    }

    /// The master's prikey, if this vault holds it.
    private func masterPrikey(of master: String, cipher: String) throws -> Data {
        if master == mainFid { return try mainPrikey() }
        guard let info = setting.keyInfoMap[master], info.hasPrivkey else {
            throw ServantRecoveryFailure.masterKeyNotHere(master: master, cipher: cipher)
        }
        do {
            return try info.decryptPrikey(symkey: configureSession.symkey())
        } catch {
            throw Failure.underlying(error)
        }
    }
}
