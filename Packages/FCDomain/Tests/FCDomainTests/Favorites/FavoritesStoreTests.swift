import XCTest
import FCCore
import FCTransport
@testable import FCDomain

final class FavoritesStoreTests: XCTestCase {

    private var baseDir: URL!

    override func setUpWithError() throws {
        baseDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("FavoritesStoreTests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: baseDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        if let baseDir { try? FileManager.default.removeItem(at: baseDir) }
    }

    private func makeSession() throws -> ActiveSession {
        let mgr = try ConfigureManager(baseDirectory: baseDir)
        let configure = try mgr.createConfigure(password: Data("pwd".utf8), kdfKind: .legacySha256)
        let info = try configure.addMain(privkey: Data(repeating: 0xA1, count: 32), label: "A")
        return try configure.unlockMain(fid: info.fid, fapi: MockFapiClient())
    }

    private func app(_ id: String, _ name: String) -> AppRecord {
        AppRecord(id: id, stdName: name)
    }

    func testAddPutsNewOnTopAndIgnoresRepeats() throws {
        let store = try makeSession().favorites
        XCTAssertEqual(try store.add(.app, id: "a", record: app("a", "A")), .added)
        XCTAssertEqual(try store.add(.app, id: "b", record: app("b", "B")), .added)
        XCTAssertEqual(try store.add(.app, id: "a", record: app("a", "A2")), .already)
        XCTAssertEqual(try store.list(.app).map(\.id), ["b", "a"])
        XCTAssertEqual(try store.list(.app).last?.record(as: AppRecord.self)?.stdName, "A")
        XCTAssertTrue(try store.list(.code).isEmpty, "kinds are separate lists")
    }

    func testBatchAddKeepsSelectionOrderOnTop() throws {
        let store = try makeSession().favorites
        try store.add(.app, id: "old", record: app("old", "Old"))
        let result = try store.add(.app, records: [(id: "x", record: app("x", "X")), (id: "y", record: app("y", "Y"))])
        XCTAssertEqual(result.added, 2)
        XCTAssertEqual(try store.list(.app).map(\.id), ["x", "y", "old"])
    }

    func testReorderRemoveAndLimit() throws {
        let store = try makeSession().favorites
        for id in ["a", "b", "c"] { try store.add(.app, id: id, record: app(id, id)) }
        try store.reorder(.app, ids: ["a", "c"])
        XCTAssertEqual(try store.list(.app).map(\.id), ["a", "c", "b"])
        try store.remove(.app, id: "c")
        XCTAssertEqual(try store.list(.app).map(\.id), ["a", "b"])

        for i in 0..<(FavoritesStore.maxPerKind - 2) {
            try store.add(.code, id: "c\(i)", record: app("c\(i)", "c"))
        }
        try store.add(.code, id: "last1", record: app("last1", "c"))
        try store.add(.code, id: "last2", record: app("last2", "c"))
        XCTAssertEqual(try store.list(.code).count, FavoritesStore.maxPerKind)
        XCTAssertEqual(try store.add(.code, id: "over", record: app("over", "c")), .full)
    }

    func testRefreshReplacesFoundAndMarksMissing() throws {
        let store = try makeSession().favorites
        try store.add(.app, id: "a", record: app("a", "Old name"))
        try store.add(.app, id: "b", record: app("b", "B"))
        let fresh = try JSONEncoder().encode(app("a", "New name"))
        try store.refreshed(.app, found: ["a": fresh])
        let rows = Dictionary(uniqueKeysWithValues: try store.list(.app).map { ($0.id, $0) })
        XCTAssertEqual(rows["a"]?.record(as: AppRecord.self)?.stdName, "New name")
        XCTAssertNil(rows["a"]?.missing)
        XCTAssertEqual(rows["b"]?.missing, true)
        XCTAssertEqual(rows["b"]?.record(as: AppRecord.self)?.stdName, "B", "a missing one keeps its snapshot")
    }
}
