import Foundation
import Compression

/// A zip whose bytes depend only on the entries given: no timestamps, no
/// extra fields, no comment, no directory entries, entries in path order.
/// The same files make the same archive, so a code whose sources did not
/// change keeps its DID from one release to the next.
///
/// `git archive` cannot promise that: the commit id goes into the archive
/// comment, and archiving a tree stamps the current time.
public enum DeterministicZip {

    public struct Entry: Sendable {
        public var path: String
        public var data: Data
        public var executable: Bool

        public init(path: String, data: Data, executable: Bool = false) {
            self.path = path
            self.data = data
            self.executable = executable
        }
    }

    /// 1980-01-01 00:00, the earliest DOS date.
    static let dosTime: UInt16 = 0
    static let dosDate: UInt16 = (0 << 9) | (1 << 5) | 1

    public static func archive(_ entries: [Entry]) -> Data {
        let sorted = entries.sorted { $0.path.utf8.lexicographicallyPrecedes($1.path.utf8) }
        var out = Data()
        var central = Data()
        for entry in sorted {
            let name = Data(entry.path.utf8)
            let crc = CRC32.checksum(entry.data)
            // Deflate only when it pays; a stored entry is just as valid.
            let deflated = deflate(entry.data)
            let (method, body): (UInt16, Data) = (deflated.map { $0.count < entry.data.count } ?? false)
                ? (8, deflated!) : (0, entry.data)
            let offset = UInt32(out.count)
            let flags: UInt16 = 1 << 11 // names are UTF-8

            out.le32(0x0403_4b50)
            out.le16(20); out.le16(flags); out.le16(method)
            out.le16(dosTime); out.le16(dosDate)
            out.le32(crc); out.le32(UInt32(body.count)); out.le32(UInt32(entry.data.count))
            out.le16(UInt16(name.count)); out.le16(0)
            out.append(name)
            out.append(body)

            let mode: UInt32 = entry.executable ? 0o100755 : 0o100644
            central.le32(0x0201_4b50)
            central.le16((3 << 8) | 20) // made by Unix, spec 2.0
            central.le16(20); central.le16(flags); central.le16(method)
            central.le16(dosTime); central.le16(dosDate)
            central.le32(crc); central.le32(UInt32(body.count)); central.le32(UInt32(entry.data.count))
            central.le16(UInt16(name.count)); central.le16(0); central.le16(0)
            central.le16(0); central.le16(0)
            central.le32(mode << 16)
            central.le32(offset)
            central.append(name)
        }
        let centralOffset = UInt32(out.count)
        out.append(central)
        out.le32(0x0605_4b50)
        out.le16(0); out.le16(0)
        out.le16(UInt16(sorted.count)); out.le16(UInt16(sorted.count))
        out.le32(UInt32(central.count)); out.le32(centralOffset)
        out.le16(0)
        return out
    }

    /// One file listed in a zip's central directory.
    public struct Listed: Equatable, Sendable {
        public var path: String
        public var crc: UInt32
        public var size: UInt32
    }

    /// The files in any zip's central directory (directory entries left
    /// out), or nil when `data` is not a zip this can read: zip64 and
    /// archive comments that hide the end record are not supported.
    public static func listing(_ data: Data) -> [Listed]? {
        let bytes = [UInt8](data)
        func u16(_ i: Int) -> Int { Int(bytes[i]) | Int(bytes[i + 1]) << 8 }
        func u32(_ i: Int) -> UInt32 {
            UInt32(bytes[i]) | UInt32(bytes[i + 1]) << 8 | UInt32(bytes[i + 2]) << 16 | UInt32(bytes[i + 3]) << 24
        }
        guard bytes.count >= 22 else { return nil }
        // The end record sits in the last 22 bytes plus at most a 64 KiB comment.
        var end = -1
        var i = bytes.count - 22
        while i >= max(0, bytes.count - 22 - 0xFFFF) {
            if u32(i) == 0x0605_4b50 { end = i; break }
            i -= 1
        }
        guard end >= 0 else { return nil }
        let count = u16(end + 10)
        var p = Int(u32(end + 16))
        var out: [Listed] = []
        for _ in 0..<count {
            guard p + 46 <= bytes.count, u32(p) == 0x0201_4b50 else { return nil }
            let nameLen = u16(p + 28), extraLen = u16(p + 30), commentLen = u16(p + 32)
            guard p + 46 + nameLen <= bytes.count else { return nil }
            let name = String(decoding: bytes[(p + 46)..<(p + 46 + nameLen)], as: UTF8.self)
            if !name.hasSuffix("/") {
                out.append(Listed(path: name, crc: u32(p + 16), size: u32(p + 24)))
            }
            p += 46 + nameLen + extraLen + commentLen
        }
        return out
    }

    /// Whether `zip` holds exactly `entries` (same paths, CRCs and sizes),
    /// whatever each side's top folder is called: a release's source zip
    /// may be rooted at the repo name where the entries carry the code's
    /// name. Compression, order and timestamps do not matter.
    public static func holdsSameFiles(_ zip: Data, as entries: [Entry]) -> Bool {
        guard let listed = listing(zip) else { return false }
        func dropTop(_ path: String) -> String? {
            guard let slash = path.firstIndex(of: "/") else { return nil }
            return String(path[path.index(after: slash)...])
        }
        var want: [String: (UInt32, UInt32)] = [:]
        for e in entries {
            guard let p = dropTop(e.path) else { return false }
            want[p] = (CRC32.checksum(e.data), UInt32(e.data.count))
        }
        guard listed.count == want.count else { return false }
        for l in listed {
            guard let p = dropTop(l.path), let w = want[p], w.0 == l.crc, w.1 == l.size else { return false }
        }
        return true
    }

    /// Raw deflate (RFC 1951). Apple's `COMPRESSION_ZLIB` is zlib at level
    /// 5, a fixed encoder, so the output is a function of the input.
    static func deflate(_ data: Data) -> Data? {
        guard !data.isEmpty else { return nil }
        let capacity = data.count + data.count / 10 + 64
        var output = Data(count: capacity)
        let written = output.withUnsafeMutableBytes { dst in
            data.withUnsafeBytes { src in
                compression_encode_buffer(
                    dst.bindMemory(to: UInt8.self).baseAddress!, capacity,
                    src.bindMemory(to: UInt8.self).baseAddress!, data.count,
                    nil, COMPRESSION_ZLIB
                )
            }
        }
        guard written > 0 else { return nil }
        return output.prefix(written)
    }
}

enum CRC32 {
    static let table: [UInt32] = (0..<256).map { i in
        var c = UInt32(i)
        for _ in 0..<8 { c = (c & 1) != 0 ? 0xEDB8_8320 ^ (c >> 1) : c >> 1 }
        return c
    }

    static func checksum(_ data: Data) -> UInt32 {
        var c: UInt32 = 0xFFFF_FFFF
        for byte in data { c = table[Int((c ^ UInt32(byte)) & 0xFF)] ^ (c >> 8) }
        return c ^ 0xFFFF_FFFF
    }
}

private extension Data {
    mutating func le16(_ v: UInt16) { Swift.withUnsafeBytes(of: v.littleEndian) { append(contentsOf: $0) } }
    mutating func le32(_ v: UInt32) { Swift.withUnsafeBytes(of: v.littleEndian) { append(contentsOf: $0) } }
}
