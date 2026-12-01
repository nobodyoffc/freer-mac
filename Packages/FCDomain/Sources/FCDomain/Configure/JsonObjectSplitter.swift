import Foundation

/// Splits concatenated JSON objects — the shape every Safe backup has — and
/// steps over damage instead of stopping at it.
///
/// A backup scanned code by code arrives as the codes' text joined in scan
/// order. When a code is lost, the item it belonged to is cut short; a bare
/// brace counter then lets the cut item swallow the next one, or every one
/// after it. Here each candidate `{…}` is matched with strings and escapes
/// honoured and then parsed strictly; one that fails is dropped and the
/// search restarts at the next `{`, which is where the following item
/// begins. So a missing code costs only its own item, and whole items read
/// in any order. Safe for Mac's `BackupCodec.splitJsonObjects` does the same.
///
/// Objects inside a top-level array are found too. An object left open at
/// the end contributes nothing.
public enum JsonObjectSplitter {

    public static func split(_ text: String) -> [String] {
        let bytes = Array(text.utf8)
        return ranges(bytes).compactMap { String(bytes: bytes[$0], encoding: .utf8) }
    }

    /// Where each object sits, in UTF-8 offsets. The structural characters
    /// are all ASCII, and no byte of a multi-byte UTF-8 character is, so
    /// scanning bytes is exact.
    static func ranges(_ bytes: [UInt8]) -> [ClosedRange<Int>] {
        var out: [ClosedRange<Int>] = []
        var from = 0
        while let start = firstOpenBrace(bytes, from: from) {
            if let end = matchingBrace(bytes, start: start), isObject(bytes[start ... end]) {
                out.append(start ... end)
                from = end + 1
            } else {
                from = start + 1
            }
        }
        return out
    }

    /// True when text after the last whole object opens another one: an
    /// item whose next part is still to be scanned.
    public static func endsOpen(_ text: String) -> Bool {
        let bytes = Array(text.utf8)
        let tail = ranges(bytes).last.map { $0.upperBound + 1 } ?? 0
        return firstOpenBrace(bytes, from: tail) != nil
    }

    private static let open = UInt8(ascii: "{")
    private static let close = UInt8(ascii: "}")
    private static let quote = UInt8(ascii: "\"")
    private static let backslash = UInt8(ascii: "\\")

    private static func firstOpenBrace(_ bytes: [UInt8], from: Int) -> Int? {
        guard from < bytes.count else { return nil }
        return bytes[from...].firstIndex(of: open)
    }

    private static func matchingBrace(_ bytes: [UInt8], start: Int) -> Int? {
        var depth = 0
        var inString = false
        var escaped = false
        for i in start ..< bytes.count {
            let b = bytes[i]
            if inString {
                if escaped { escaped = false }
                else if b == backslash { escaped = true }
                else if b == quote { inString = false }
                continue
            }
            switch b {
            case quote: inString = true
            case open: depth += 1
            case close:
                depth -= 1
                if depth == 0 { return i }
            default: break
            }
        }
        return nil
    }

    private static func isObject(_ slice: ArraySlice<UInt8>) -> Bool {
        (try? JSONSerialization.jsonObject(with: Data(slice))) is [String: Any]
    }
}
