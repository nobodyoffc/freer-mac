import XCTest
@testable import FCDomain

/// What ``ConstructFollowingSync`` calls a change to a followed record.
final class ConstructFollowingTests: XCTestCase {

    private func app(active: Bool = true, closed: Bool = false, ver: String? = "1") throws -> AppRecord {
        var json: [String: Any] = ["id": "a1", "active": active, "closed": closed]
        if let ver { json["ver"] = ver }
        return try JSONDecoder().decode(AppRecord.self, from: JSONSerialization.data(withJSONObject: json))
    }

    func testTheHistoryOpDecides() throws {
        let row = try app()
        XCTAssertEqual(ConstructFollowingSync.change(op: "update", row: row, old: nil), .updated)
        XCTAssertEqual(ConstructFollowingSync.change(op: "recover", row: row, old: nil), .updated)
        XCTAssertEqual(ConstructFollowingSync.change(op: "stop", row: row, old: nil), .stopped)
        XCTAssertEqual(ConstructFollowingSync.change(op: "close", row: row, old: nil), .stopped)
        XCTAssertNil(ConstructFollowingSync.change(op: "rate", row: row, old: row), "a rating is no news")
    }

    func testWithoutTheOpTheFieldsDecide() throws {
        XCTAssertEqual(ConstructFollowingSync.change(op: nil, row: try app(active: false), old: try app()), .stopped)
        XCTAssertEqual(ConstructFollowingSync.change(op: nil, row: try app(closed: true), old: try app()), .stopped)
        XCTAssertEqual(ConstructFollowingSync.change(op: nil, row: try app(), old: try app(active: false)), .updated)
        XCTAssertEqual(ConstructFollowingSync.change(op: nil, row: try app(ver: "2"), old: try app()), .updated)
        XCTAssertNil(ConstructFollowingSync.change(op: nil, row: try app(), old: try app()))
        XCTAssertNil(ConstructFollowingSync.change(op: nil, row: try app(ver: "2"), old: nil),
                     "first seen with no op: not news")
    }

    func testAllFourKindsAreFollowable() {
        XCTAssertEqual(ConstructKind.allCases.map(\.index), ["app", "service", "protocol", "code"])
    }
}
