import Foundation
import FCCore

/// FVEP11 2.5: a root protocol (`sn` 0) can pin its family by listing the
/// PID and DID of every member under `## <TYPE> List`. The root's own DID
/// then fixes the text of the whole family.
public struct FamilyRow: Equatable, Sendable {
    public var ver: String
    public var pid: String
    public var did: String

    public init(ver: String, pid: String, did: String) {
        self.ver = ver
        self.pid = pid
        self.did = did
    }
}

/// One member of a pinned family, as the plan sees it.
public struct FamilyMember: Equatable, Sendable {
    public var ref: ProtocolRef
    /// Its row once the plan's carves are out. A member not published yet
    /// has ``ReleaseCarves/placeholderId`` for a PID.
    public var planned: FamilyRow
    /// Its row if its carve does not go out; nil for one never published.
    public var current: FamilyRow?
}

public enum FamilyFailure: Error, Equatable, CustomStringConvertible {
    case malformed(String)
    case noRow(String)
    case notAMember(String)
    case stopped(String)
    case unusable(String)
    case notCarved(String)

    public var description: String {
        switch self {
        case .malformed(let why): return String(localized: "its member list cannot be read: \(why)")
        case .noRow(let ref): return String(localized: "its member list has no row for \(ref); add one")
        case .notAMember(let ref): return String(localized: "its member list names \(ref), which is neither on chain nor in these repos; remove the row")
        case .stopped(let ref): return String(localized: "its member list names \(ref), which is stopped on chain; remove the row or recover it first")
        case .unusable(let ref): return String(localized: "\(ref) has no settled PID and DID to list yet; resolve it first")
        case .notCarved(let ref): return String(localized: "\(ref) has no PID to list: its own carve did not go out")
        }
    }
}

extension ProtocolDoc {
    /// Where a root's member table is, and which column holds what.
    struct MemberTable {
        var rows: Range<Int>
        var columns: Int
        var sn: Int, ver: Int, pid: Int, did: Int
    }

    /// The member table of a root that pins its family; nil when the list
    /// has no `PID` and `DID` columns, or there is no list.
    static func memberTable(_ lines: [String], type: String) -> MemberTable? {
        guard let body = section(lines, heading: "\(type) List"),
              let table = firstTableRange(Array(lines[body])) else { return nil }
        let start = body.lowerBound + table.lowerBound, end = body.lowerBound + table.upperBound
        guard let header = cells(lines[start])?.map({ $0.trimmingCharacters(in: .whitespaces) }),
              let sn = header.firstIndex(of: "SN"), header.contains("Name"),
              let ver = header.firstIndex(of: "Ver"),
              let pid = header.firstIndex(of: "PID"), let did = header.firstIndex(of: "DID") else { return nil }
        return MemberTable(rows: min(start + 2, end)..<end, columns: header.count, sn: sn, ver: ver, pid: pid, did: did)
    }

    /// The cells of a pipe-table line that starts and ends with a pipe. An
    /// escaped pipe (`\\|`) belongs to its cell.
    static func cells(_ line: String) -> [String]? {
        let t = line.trimmingCharacters(in: .whitespaces)
        var out: [String] = [], cell = "", escaped = false
        for c in t {
            if c == "|", !escaped { out.append(cell); cell = "" } else { cell.append(c) }
            escaped = c == "\\" && !escaped
        }
        guard out.count >= 2, out[0].isEmpty, cell.isEmpty else { return nil }
        return Array(out.dropFirst())
    }

    static func splitLines(_ data: Data) -> (lines: [String], newline: String) {
        let text = String(decoding: data, as: UTF8.self)
        let newline = text.contains("\r\n") ? "\r\n" : "\n"
        return (text.components(separatedBy: newline), newline)
    }

    /// Whether this data is a root that pins its family.
    static func listsMembers(_ data: Data, type: String, sn: String) -> Bool {
        sn == "0" && memberTable(splitLines(data).lines, type: type) != nil
    }

    /// The `sn` of each member row, in order, the root's own left out.
    static func listedMembers(in data: Data, type: String) throws -> [String] {
        let lines = splitLines(data).lines
        guard let table = memberTable(lines, type: type) else { throw FamilyFailure.malformed("no table") }
        var out: [String] = [], last = -1
        for i in table.rows {
            let sn = try serial(lines[i], table)
            guard sn > last else { throw FamilyFailure.malformed(String(localized: "SN \(String(sn)) is repeated or out of order")) }
            last = sn
            if sn != 0 { out.append(String(sn)) }
        }
        return out
    }

    private static func serial(_ line: String, _ table: MemberTable) throws -> Int {
        guard let cells = cells(line), cells.count == table.columns,
              let sn = Int(cells[table.sn].trimmingCharacters(in: .whitespaces)), sn >= 0 else {
            throw FamilyFailure.malformed(line)
        }
        return sn
    }

    /// The document with `Ver`, `PID` and `DID` written into every member
    /// row, keyed by `sn`. The root's own row gets `ver` and no PID or DID.
    /// Everything else is left byte for byte.
    static func fillingMembers(_ members: [String: FamilyRow], rootVer: String, type: String, in data: Data) throws -> Data {
        var (lines, newline) = splitLines(data)
        guard let table = memberTable(lines, type: type) else { throw FamilyFailure.malformed("no table") }
        for i in table.rows {
            let sn = try serial(lines[i], table)
            let row: FamilyRow
            if sn == 0 {
                row = FamilyRow(ver: rootVer, pid: "", did: "")
            } else if let member = members[String(sn)] {
                row = member
            } else {
                throw FamilyFailure.notAMember("\(type)\(sn)")
            }
            var c = cells(lines[i])!
            c[table.ver] = row.ver
            c[table.pid] = row.pid
            c[table.did] = row.did
            lines[i] = "|" + c.joined(separator: "|") + "|"
        }
        return Data(lines.joined(separator: newline).utf8)
    }
}

extension ReleaseSyncFiles {
    /// A root's bytes as they are carved: the member rows filled in and,
    /// for an update, its own PID.
    static func rootData(_ doc: ProtocolDoc, rows: [String: FamilyRow], pid: String?) throws -> Data {
        let filled = try ProtocolDoc.fillingMembers(rows, rootVer: doc.ver, type: doc.type, in: Data(contentsOf: doc.url))
        return try pid.map { try ProtocolDoc.fillingPid($0, in: filled) } ?? filled
    }

    static func did(_ data: Data) -> String { Hex.encode(Hash.doubleSha256(data)).lowercased() }
}

extension ProtocolPlanItem {
    /// The root's bytes with every member as planned.
    func plannedRootData(_ members: [FamilyMember]) throws -> Data {
        try ReleaseSyncFiles.rootData(doc, rows: Dictionary(uniqueKeysWithValues: members.map { ($0.ref.sn, $0.planned) }),
                                      pid: action.targetId)
    }
}

extension ReleasePlan {
    /// The selection with the root of every pinned family that has a
    /// selected member: a changed member and its root go out together.
    public func addingRoots(to selected: Set<String>) -> Set<String> {
        var out = selected
        for root in protocols where root.action.carves {
            guard let members = root.members else { continue }
            if members.contains(where: { selected.contains(ReleasePlanner.choiceKey(protocol: $0.ref)) }) {
                out.insert(ReleasePlanner.choiceKey(protocol: root.doc.ref))
            }
        }
        return out
    }
}

extension ReleasePlanner {
    /// The members a root must list: the owner's active protocols of its
    /// type, from the repos and, for those in no scanned repo, the chain.
    static func family(of root: ProtocolDoc, items: [ProtocolPlanItem], chain: [ProtocolSpec],
                       log: ReleaseRunLog) throws -> [FamilyMember] {
        var members: [ProtocolRef: FamilyMember] = [:], stopped = Set<ProtocolRef>(), local = Set<ProtocolRef>()

        func row(_ record: ProtocolSpec, _ ref: ProtocolRef) throws -> FamilyRow {
            guard let ver = record.ver, !ver.isEmpty, let did = record.did, !did.isEmpty else {
                throw FamilyFailure.unusable(ref.description)
            }
            return FamilyRow(ver: ver, pid: record.id, did: did)
        }

        for item in items where item.doc.type == root.type && item.doc.sn != root.sn {
            let ref = item.doc.ref
            local.insert(ref)
            if let record = item.record, record.active == false { stopped.insert(ref); continue }
            switch item.action {
            case .unchanged, .blocked:
                guard let record = item.record else { throw FamilyFailure.unusable(ref.description) }
                let now = try row(record, ref)
                members[ref] = FamilyMember(ref: ref, planned: now, current: now)
            case .update(let id):
                // A record without a DID yet is listable once updated.
                members[ref] = FamilyMember(ref: ref, planned: FamilyRow(ver: item.doc.ver, pid: id, did: item.carveDid),
                                            current: item.record.flatMap { try? row($0, ref) })
            case .publish:
                members[ref] = FamilyMember(ref: ref, planned: FamilyRow(ver: item.doc.ver, pid: ReleaseCarves.placeholderId,
                                                                         did: item.carveDid), current: nil)
            case .pending(let id, _, _, _):
                // Edited after a publish that is still unconfirmed: what
                // went out is not what is here, so wait for it to land.
                guard log.entries[choiceKey(protocol: ref)]?.did == item.carveDid else {
                    throw FamilyFailure.unusable(ref.description)
                }
                let sent = FamilyRow(ver: item.doc.ver, pid: id, did: item.carveDid)
                members[ref] = FamilyMember(ref: ref, planned: sent, current: sent)
            case .ambiguous, .invalid:
                throw FamilyFailure.unusable(ref.description)
            }
        }
        for record in chain where record.type == root.type {
            let ref = ProtocolRef(type: root.type, sn: record.sn.flatMap { Int($0) }.map(String.init) ?? (record.sn ?? ""))
            guard ref.sn != root.sn, !local.contains(ref) else { continue }
            if record.active == false { stopped.insert(ref); continue }
            guard members[ref] == nil else { throw FamilyFailure.unusable(ref.description) }
            let now = try row(record, ref)
            members[ref] = FamilyMember(ref: ref, planned: now, current: now)
        }

        let listed = try ProtocolDoc.listedMembers(in: Data(contentsOf: root.url), type: root.type)
        for sn in listed {
            let ref = ProtocolRef(type: root.type, sn: sn)
            guard members[ref] == nil else { continue }
            throw stopped.contains(ref) ? FamilyFailure.stopped(ref.description) : FamilyFailure.notAMember(ref.description)
        }
        let sorted = members.values.sorted { refOrder($0.ref, $1.ref) }
        if let missing = sorted.first(where: { !listed.contains($0.ref.sn) }) {
            throw FamilyFailure.noRow(missing.ref.description)
        }
        return sorted
    }

    /// Settles a pinned root once its members' actions are known: its DID
    /// is that of the document with the list filled in.
    static func settleRoot(_ item: inout ProtocolPlanItem, items: [ProtocolPlanItem], chain: [ProtocolSpec], log: ReleaseRunLog) {
        // Its own PID or key is in doubt; that is reported as it stands.
        switch item.action {
        case .invalid, .ambiguous: return
        default: break
        }
        do {
            let members = try family(of: item.doc, items: items, chain: chain, log: log)
            item.members = members
            guard let record = item.record else {
                item.action = .publish
                item.carveDid = ReleaseSyncFiles.did(try item.plannedRootData(members))
                return
            }
            item.action = .update(id: record.id)
            item.carveDid = ReleaseSyncFiles.did(try item.plannedRootData(members))
            // Published with an empty PID row, and not changed since.
            let rows = Dictionary(uniqueKeysWithValues: members.map { ($0.ref.sn, $0.planned) })
            let asPublished = ReleaseSyncFiles.did(try ReleaseSyncFiles.rootData(item.doc, rows: rows, pid: nil))
            if record.did == item.carveDid || record.did == asPublished {
                item.action = .unchanged(id: record.id)
            } else if record.active == false {
                item.action = .blocked(id: record.id, reason: String(localized: "stopped on chain; recover it first"))
            }
        } catch {
            item.members = nil
            let why = String(describing: error)
            if let record = item.record {
                item.action = .blocked(id: record.id, reason: why)
            } else if log.entries[choiceKey(protocol: item.doc.ref)] == nil {
                item.action = .invalid(why)
            } // else its publish is out and unconfirmed: it stays pending.
        }
    }
}
