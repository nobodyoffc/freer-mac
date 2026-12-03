import Foundation

/// Sorts rows kept on this device — Favorites, Following, Drafts,
/// Hidden — by the same field names the chain index sorts on.
///
/// The field is read from the row's own JSON, so one routine serves
/// every record type: the records decode from the index, so their keys
/// are the index's field names. Rows without the field go last in
/// either direction; ties keep the order they came in.
public enum LocalSort {

    public static func sorted<R: Encodable>(_ rows: [R], by key: String?, ascending: Bool) -> [R] {
        guard let key, rows.count > 1 else { return rows }
        let encoder = JSONEncoder()
        let keyed: [(row: R, value: Value?, at: Int)] = rows.enumerated().map { i, row in
            let object = (try? encoder.encode(row))
                .flatMap { try? JSONSerialization.jsonObject(with: $0) } as? [String: Any]
            return (row, object.flatMap { Value($0[key]) }, i)
        }
        return keyed.sorted { a, b in order(a.value, a.at, b.value, b.at, ascending) }.map(\.row)
    }

    /// The same, by a value read from each row — for lists sorted on
    /// what the row computes (a display name) rather than a stored field.
    public static func sorted<R>(_ rows: [R], ascending: Bool, by value: (R) -> Any?) -> [R] {
        guard rows.count > 1 else { return rows }
        let keyed = rows.enumerated().map { i, row in (row: row, value: Value(value(row)), at: i) }
        return keyed.sorted { a, b in order(a.value, a.at, b.value, b.at, ascending) }.map(\.row)
    }

    private static func order(_ x: Value?, _ i: Int, _ y: Value?, _ j: Int, _ ascending: Bool) -> Bool {
        switch (x, y) {
        case let (x?, y?):
            let c = x.compare(y)
            if c != .orderedSame { return ascending ? c == .orderedAscending : c == .orderedDescending }
            return i < j
        case (_?, nil): return true
        case (nil, _?): return false
        case (nil, nil): return i < j
        }
    }

    enum Value {
        case number(Double)
        case text(String)

        init?(_ any: Any?) {
            switch any {
            case let n as NSNumber: self = .number(n.doubleValue)
            case let d as Date: self = .number(d.timeIntervalSince1970)
            case let s as String where !s.isEmpty:
                if let d = Double(s) { self = .number(d) } else { self = .text(s) }
            case let list as [Any] where !list.isEmpty:
                self = .text(list.map { "\($0)" }.joined(separator: ", "))
            default: return nil
            }
        }

        func compare(_ other: Value) -> ComparisonResult {
            switch (self, other) {
            case let (.number(x), .number(y)): return x < y ? .orderedAscending : (x > y ? .orderedDescending : .orderedSame)
            case let (.text(x), .text(y)): return x.localizedStandardCompare(y)
            case (.number, .text): return .orderedAscending
            case (.text, .number): return .orderedDescending
            }
        }
    }
}
