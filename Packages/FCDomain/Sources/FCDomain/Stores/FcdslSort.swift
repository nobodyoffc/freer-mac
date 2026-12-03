import Foundation

/// The `sort` clause of a browse: the chosen field, or the default one,
/// with `id` after it so the order is total and the server's `last`
/// cursor pages it.
enum FcdslSort {
    static func clause(_ field: String?, default def: String, id: String, order: String) -> [[String: String]] {
        let by = field ?? def
        var out = [["field": by, "order": order]]
        if by != id { out.append(["field": id, "order": order]) }
        return out
    }
}
