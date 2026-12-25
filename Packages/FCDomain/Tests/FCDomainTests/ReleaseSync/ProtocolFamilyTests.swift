import XCTest
import FCCore
@testable import FCDomain

/// FVEP11 2.5: a root that lists its members' PIDs and DIDs.
final class ProtocolFamilyTests: XCTestCase {
    var t: ReleasePlannerTests!
    var log: URL { t.dir.appendingPathComponent("log.json") }
    let p0 = String(repeating: "a", count: 64)

    override func setUpWithError() throws {
        t = ReleasePlannerTests()
        try t.setUpWithError()
    }
    override func tearDown() { t.tearDown() }

    let rootPath = "Protocols/FEIP0V1_P0.md"
    var rootURL: URL { t.dir.appendingPathComponent(rootPath) }

    static func table(_ rows: [(String, String, String, String)], status: String = "") -> String {
        "\n## FEIP List\n\nProse.\n\n|SN|Name|Ver|Status|Description|PID|DID|\n|---|---|---|---|---|---|---|\n"
            + rows.map { "|\($0.0)|[N](x.md)|\($0.1)|\(status)|a \\| b|\($0.2)|\($0.3)|\n" }.joined()
    }

    func writeRoot(_ sns: [String], pid: String = "") throws -> ProtocolDoc {
        let md = ProtocolDocTests.markdown(sn: "0", ver: "1", pid: pid, title: "P0", abstract: "root")
            + Self.table([("0", "1", "", "")] + sns.map { ($0, "", "", "") })
        try Data(md.utf8).write(to: rootURL)
        return try loadRoot()
    }
    func loadRoot() throws -> ProtocolDoc { try ProtocolDoc.load(url: rootURL, relativePath: rootPath) }

    func plan(_ docs: [ProtocolDoc], _ chain: [ProtocolSpec] = [], log: ReleaseRunLog = ReleaseRunLog()) -> ReleasePlan {
        ReleasePlanner.plan(scans: [t.scan(docs)], chain: ReleaseChainState(protocols: chain), owner: t.owner, log: log)
    }
    func root(_ plan: ReleasePlan) -> ProtocolPlanItem { plan.protocols.first { $0.doc.sn == "0" }! }
    func key(_ sn: String) -> String { "protocol:FEIP\(sn)" }
    func rootHash() throws -> String { ReleaseSyncFiles.did(try Data(contentsOf: rootURL)) }

    @discardableResult
    func run(_ plan: ReleasePlan, _ sns: [String], _ fake: FakeBackend = FakeBackend(),
             reviewer: Reviewer? = nil) async throws -> (FakeBackend, [ReleaseRunEvent]) {
        let events = EventBox()
        var runner = ReleaseRunner(backend: fake, logURL: log)
        runner.reviewer = reviewer
        try await runner.run(plan, selected: Set(sns.map(key))) { events.add($0) }
        return (fake, events.all)
    }

    func testOnlyARootWithPidAndDidColumnsPins() throws {
        XCTAssertTrue(try writeRoot(["1"]).pinsFamily)
        XCTAssertFalse(try t.writeDoc(sn: "1").pinsFamily)
        let old = String(decoding: try Data(contentsOf: rootURL), as: UTF8.self)
            .replacingOccurrences(of: "|PID|DID|", with: "|Note|More|")
        XCTAssertFalse(ProtocolDoc.listsMembers(Data(old.utf8), type: "FEIP", sn: "0"))
    }

    func testFillingChangesOnlyTheGeneratedCells() throws {
        for newline in ["\n", "\r\n"] {
            func md(_ rows: [(String, String, String, String)], _ status: String = "") -> Data {
                Data(Self.table(rows, status: status).replacingOccurrences(of: "\n", with: newline).utf8)
            }
            let filled = try ProtocolDoc.fillingMembers(["2": .init(ver: "3", pid: "p", did: "d")], rootVer: "1", type: "FEIP",
                                                        in: md([("0", "9", "x", "y"), ("2", "", "", "")]))
            XCTAssertEqual(filled, md([("0", "1", "", ""), ("2", "3", "p", "d")], "active"))
        }
    }

    func testMembersAreCarvedFirstAndTheRootListsThem() async throws {
        let docs = [try writeRoot(["1", "2"]), try t.writeDoc(sn: "1"), try t.writeDoc(sn: "2")]
        let first = plan(docs, [t.spec("p2", sn: "2", did: "old")])
        XCTAssertEqual(root(first).action, .publish)
        let (fake, events) = try await run(first, ["0", "1", "2"])
        XCTAssertEqual(fake.calls.filter { $0.hasPrefix("P") }, ["P FEIP1 publish 01", "P FEIP2 update 02", "P FEIP0 publish 03"])
        XCTAssertTrue(events.contains(.membersWritten(file: rootPath)))

        let pid1 = String(format: "%064d", 1), pid0 = String(format: "%064d", 3)
        let did1 = docs[1].did, did2 = try ReleaseSyncFiles.didWithPid("p2", doc: docs[2])
        let text = try String(contentsOf: rootURL)
        XCTAssertTrue(text.contains("|0|[N](x.md)|1|active|a \\| b|||\n|1|[N](x.md)|1|active|a \\| b|\(pid1)|\(did1)|\n|2|[N](x.md)|1|active|a \\| b|p2|\(did2)|\n"), text)
        XCTAssertTrue(text.contains("|PID||"), "a publish names no PID")
        let entries = ReleaseRunLog.load(log).entries
        XCTAssertEqual(entries[key("0")]?.did, try rootHash(), "the carved DID is the file's")

        // The same plan again repeats nothing.
        let (again, _) = try await run(first, ["0", "1", "2"])
        XCTAssertEqual(again.calls, [])

        // Scanned before a block: pending. After: unchanged.
        let now = [try loadRoot(), docs[1], try ProtocolDoc.load(url: docs[2].url, relativePath: docs[2].relativePath)]
        guard case .pending = root(plan(now, [t.spec("p2", sn: "2", did: "old")], log: ReleaseRunLog.load(log))).action else {
            return XCTFail("pending")
        }
        let chain = [t.spec(pid0, sn: "0", did: try rootHash()), t.spec(pid1, sn: "1", did: did1), t.spec("p2", sn: "2", did: did2)]
        XCTAssertEqual(plan(now, chain, log: ReleaseRunLog.load(log)).carveCount, 0)
        XCTAssertEqual(root(plan(now, chain)).action, .unchanged(id: pid0))
        // A fresh checkout with the list never committed compares equal too.
        XCTAssertEqual(root(plan([try writeRoot(["1", "2"]), now[1], now[2]], chain)).action, .unchanged(id: pid0))
    }

    /// Text corrected under the same `ver`: the root goes out, its ver as it was.
    func testAChangedMemberUpdatesTheRoot() async throws {
        let docs = [try writeRoot(["1", "2"]), try t.writeDoc(sn: "1"), try t.writeDoc(sn: "2")]
        let p = plan(docs, [t.spec(p0, sn: "0", did: "r"), t.spec("p1", sn: "1", did: docs[1].did), t.spec("p2", sn: "2", did: "old")])
        XCTAssertEqual(root(p).action, .update(id: p0))
        XCTAssertEqual(p.addingRoots(to: [key("2")]), [key("2"), key("0")])
        XCTAssertEqual(p.addingRoots(to: ["code:Lib"]), ["code:Lib"])
        let carves = CarveBox()
        try await run(p, ["0", "2"], reviewer: Reviewer { carves.add($0); return $0 })
        guard case .protocol(let c)? = carves.all.last else { return XCTFail("no root") }
        XCTAssertEqual(c.sn, "0")
        XCTAssertEqual(c.ver, "1")
        XCTAssertEqual(c.did, try rootHash(), "review and carve show the settled DID")
        XCTAssertEqual(c.did, root(p).carveDid)
        XCTAssertTrue(try String(contentsOf: rootURL).contains("|PID|\(p0)|"))
    }

    func testAMemberUpdateThatDidNotGoOutIsListedAsItStands() async throws {
        let docs = [try writeRoot(["1", "2"]), try t.writeDoc(sn: "1"), try t.writeDoc(sn: "2")]
        let p = plan(docs, [t.spec("p1", sn: "1", did: "old1"), t.spec("p2", sn: "2", did: "old2")])
        try await run(p, ["0", "1", "2"], reviewer: Reviewer { d in
            if case .protocol(let c) = d, c.sn == "2" { return nil }
            return d
        })
        XCTAssertTrue(try String(contentsOf: rootURL).contains("|p2|old2|"))
    }

    func testAnUnpublishedMemberHoldsTheRootBack() async throws {
        let docs = [try writeRoot(["1"]), try t.writeDoc(sn: "1")]
        let before = try Data(contentsOf: rootURL)
        let (fake, events) = try await run(plan(docs), ["0"])
        XCTAssertEqual(fake.calls, [])
        XCTAssertEqual(events, [.failed(key: key("0"), FamilyFailure.notCarved("FEIP1").description)])
        XCTAssertEqual(try Data(contentsOf: rootURL), before, "nothing written")
    }

    func testARootLeftOutIsReported() async throws {
        let docs = [try writeRoot(["1"]), try t.writeDoc(sn: "1")]
        let (_, events) = try await run(plan(docs), ["1"])
        XCTAssertTrue(events.contains(.rootOutdated(root: "FEIP0")))
    }

    func testARootEditedAfterTheScanIsNotCarved() async throws {
        let docs = [try writeRoot(["1"]), try t.writeDoc(sn: "1")]
        let p = plan(docs)
        try Data((String(contentsOf: rootURL) + "edit\n").utf8).write(to: rootURL)
        let (fake, _) = try await run(p, ["0", "1"])
        XCTAssertFalse(fake.calls.contains { $0.hasPrefix("P FEIP0") })
    }

    func testRowsMustMatchTheFamily() throws {
        let one = try t.writeDoc(sn: "1")
        let c1 = t.spec("p1", sn: "1", did: one.did), c0 = t.spec(p0, sn: "0", did: "r")
        func action(_ sns: [String], _ chain: [ProtocolSpec]) throws -> ReleaseAction { root(plan([try writeRoot(sns), one], chain)).action }
        func blocked(_ f: FamilyFailure) -> ReleaseAction { .blocked(id: p0, reason: f.description) }

        XCTAssertEqual(try action([], [c0, c1]), blocked(.noRow("FEIP1")))
        XCTAssertEqual(try action([], [c1]), .invalid(FamilyFailure.noRow("FEIP1").description))
        XCTAssertEqual(try action(["1", "7"], [c0, c1]), blocked(.notAMember("FEIP7")))
        let stopped = t.spec("p7", sn: "7", did: "d7", active: false)
        XCTAssertEqual(try action(["1", "7"], [c0, c1, stopped]), .update(id: p0))
        XCTAssertEqual(try action(["1"], [c0, c1, stopped]), .update(id: p0))
        // On chain, in no scanned repo: still a member.
        let elsewhere = t.spec("p7", sn: "7", did: "d7")
        XCTAssertEqual(try action(["1"], [c0, c1, elsewhere]), blocked(.noRow("FEIP7")))
        XCTAssertEqual(try action(["1", "7"], [c0, c1, elsewhere]), .update(id: p0))
        XCTAssertEqual(try action(["1", "7"], [c0, c1, elsewhere, t.spec("q7", sn: "7", did: "e")]), blocked(.unusable("FEIP7")))
        guard case .blocked = try action(["7", "1"], [c0, c1, elsewhere]) else { return XCTFail("out of order") }
    }

    func testStoppedAndClosedMembersKeepTheirRows() async throws {
        let docs = [try writeRoot(["1", "2", "3", "4"]), try t.writeDoc(sn: "1"), try t.writeDoc(sn: "2")]
        let three = String(repeating: "3", count: 64)
        let chain = [t.spec(p0, sn: "0", did: "r"), t.spec("p1", sn: "1", did: docs[1].did),
                     t.spec("p2", sn: "2", did: "old2", active: false),          // stopped, edited here since
                     t.spec(three, sn: "3", did: "d3", active: false, closed: true),
                     t.spec("p4", sn: "4", did: "d4", active: false)]            // stopped, in no repo
        let p = plan(docs, chain)
        XCTAssertEqual(root(p).action, .update(id: p0))
        try await run(p, ["0"])
        let text = try String(contentsOf: rootURL)
        for row in ["|1|[N](x.md)|1|active|a \\| b|p1|\(docs[1].did)|", "|2|[N](x.md)|1|stopped|a \\| b|p2|old2|",
                    "|3|[N](x.md)|1|closed|a \\| b|\(three)|d3|", "|4|[N](x.md)|1|stopped|a \\| b|p4|d4|"] {
            XCTAssertTrue(text.contains(row), "\(row)\n\(text)")
        }

        // Stopping a member is itself a change of the list.
        var carved = chain
        carved[0] = t.spec(p0, sn: "0", did: try rootHash())
        XCTAssertEqual(root(plan([try loadRoot(), docs[1], docs[2]], carved)).action, .unchanged(id: p0))
        carved[1].active = false
        XCTAssertEqual(root(plan([try loadRoot(), docs[1], docs[2]], carved)).action, .update(id: p0))

        // The closed member's document is still in the repo, naming its record.
        let doc3 = try t.writeDoc(sn: "3", pid: three)
        XCTAssertEqual(root(plan([try loadRoot(), docs[1], docs[2], doc3], carved)).members?.first { $0.ref.sn == "3" }?.current?.status, .closed)
    }

    func testOfSeveralClosedRecordsTheRowKeepsItsOwn() throws {
        let a = String(repeating: "c", count: 64), b = String(repeating: "d", count: 64)
        let chain = [t.spec(p0, sn: "0", did: "r"), t.spec(a, sn: "1", did: "da", active: false, closed: true),
                     t.spec(b, sn: "1", did: "db", active: false, closed: true)]
        XCTAssertEqual(root(plan([try writeRoot(["1"])], chain)).action, .blocked(id: p0, reason: FamilyFailure.unusable("FEIP1").description))
        let md = try String(contentsOf: rootURL).replacingOccurrences(of: "|1|[N](x.md)|||a \\| b|||", with: "|1|[N](x.md)|||a \\| b|\(b)||")
        try Data(md.utf8).write(to: rootURL)
        XCTAssertEqual(root(plan([try loadRoot()], chain)).members?.map(\.planned), [.init(ver: "1", status: .closed, pid: b, did: "db")])
        // Never listed: no row is asked for.
        XCTAssertEqual(root(plan([try writeRoot([])], chain)).action, .update(id: p0))
    }

    func testAPinnedTableWithoutAStatusColumnIsReported() throws {
        _ = try writeRoot([])
        let md = try String(contentsOf: rootURL).replacingOccurrences(of: "|Ver|Status|", with: "|Ver|State|")
        try Data(md.utf8).write(to: rootURL)
        guard case .invalid(let why) = root(plan([try loadRoot()])).action else { return XCTFail("invalid") }
        XCTAssertTrue(why.contains("Status"), why)
    }
}

final class CarveBox: @unchecked Sendable {
    private let lock = NSLock()
    private var items: [ReleaseDraft] = []
    func add(_ d: ReleaseDraft) { lock.withLock { items.append(d) } }
    var all: [ReleaseDraft] { lock.withLock { items } }
}
