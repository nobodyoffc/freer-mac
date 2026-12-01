import XCTest
@testable import FCDomain

/// A backup scanned code by code can lose a code or arrive out of order; the
/// splitter must cost only the damaged item, never its neighbours.
final class JsonObjectSplitterTests: XCTestCase {

    private let a = #"{"id":"A","label":"一{二}"}"#
    private let b = #"{"id":"B","note":"say \"}\""}"#
    private let c = #"{"id":"C","list":[{"x":1}]}"#

    func testWholeObjectsInOrder() {
        XCTAssertEqual(JsonObjectSplitter.split([a, b, c].joined(separator: "\n\n")), [a, b, c])
    }

    func testCutObjectCostsOnlyItself() {
        let cut = String(b.prefix(12))
        XCTAssertEqual(JsonObjectSplitter.split(a + "\n\n" + cut + c), [a, c])
    }

    func testLostMiddleOfObjectCostsOnlyItself() {
        let head = String(a.prefix(10)), tail = String(a.suffix(8))
        XCTAssertEqual(JsonObjectSplitter.split(head + tail + "\n\n" + b), [b])
    }

    func testAnyOrder() {
        XCTAssertEqual(JsonObjectSplitter.split(c + b + a), [c, b, a])
    }

    func testOpenTail() {
        XCTAssertTrue(JsonObjectSplitter.endsOpen(a + "\n\n" + String(b.prefix(5))))
        XCTAssertFalse(JsonObjectSplitter.endsOpen(a + "\n\n" + b))
        XCTAssertEqual(JsonObjectSplitter.split(a + String(b.prefix(5))), [a])
    }

    func testArrayElements() {
        XCTAssertEqual(JsonObjectSplitter.split("[\(a),\(b)]"), [a, b])
    }

    func testEmptyAndNoise() {
        XCTAssertEqual(JsonObjectSplitter.split(""), [])
        XCTAssertEqual(JsonObjectSplitter.split("}}{"), [])
    }
}
