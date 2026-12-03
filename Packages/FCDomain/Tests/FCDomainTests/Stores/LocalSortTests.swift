import XCTest
@testable import FCDomain

final class LocalSortTests: XCTestCase {
    private struct Row: Codable, Equatable { var name: String?; var height: Int64? }

    func testSortsByTheNamedField() {
        let rows = [Row(name: "b", height: 3), Row(name: "A", height: 1), Row(name: "c", height: 2)]
        XCTAssertEqual(LocalSort.sorted(rows, by: "name", ascending: true).map(\.name), ["A", "b", "c"])
        XCTAssertEqual(LocalSort.sorted(rows, by: "height", ascending: false).map(\.height), [3, 2, 1])
    }

    func testMissingValuesGoLastAndNoKeyKeepsTheOrder() {
        let rows = [Row(name: nil, height: 1), Row(name: "z", height: 2), Row(name: "a", height: 3)]
        XCTAssertEqual(LocalSort.sorted(rows, by: "name", ascending: false).map(\.height), [2, 3, 1])
        XCTAssertEqual(LocalSort.sorted(rows, by: nil, ascending: true), rows)
    }

    func testRecordKeysAreTheIndexFieldNames() throws {
        let app = try JSONDecoder().decode(AppRecord.self, from: Data(#"{"id":"x","stdName":"Zed","lastHeight":7}"#.utf8))
        let other = try JSONDecoder().decode(AppRecord.self, from: Data(#"{"id":"y","stdName":"Amy","lastHeight":9}"#.utf8))
        XCTAssertEqual(LocalSort.sorted([app, other], by: AppService.Field.stdName.wire, ascending: true).map(\.id), ["y", "x"])
        XCTAssertEqual(LocalSort.sorted([app, other], by: AppService.Field.lastHeight.wire, ascending: true).map(\.id), ["x", "y"])
    }
}
