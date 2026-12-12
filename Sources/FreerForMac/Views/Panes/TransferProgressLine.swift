import SwiftUI

/// A download's state as a view sees it: bytes so far, the size when a
/// source said it, and the current speed.
struct TransferProgress: Equatable {
    private(set) var received: Int64 = 0
    private(set) var total: Int64?
    /// Bytes per second over the last second or so, smoothed; nil until
    /// there is a second's worth to measure.
    private(set) var bytesPerSecond: Double?

    /// The last point the speed was measured from; nil until the first
    /// bytes after a (re)start, which may include a resumed part and so
    /// say nothing about the link.
    private var sample: (at: Date, bytes: Int64)?

    static func == (a: Self, b: Self) -> Bool {
        a.received == b.received && a.total == b.total && a.bytesPerSecond == b.bytesPerSecond
    }

    /// A new source: the size it reported, and the count from zero.
    mutating func restart(total: Int64?) {
        self.total = total
        received = 0
        sample = nil
        bytesPerSecond = nil
    }

    /// A corrected size for the same source: the count and speed go on.
    mutating func resize(total: Int64?) {
        self.total = total
    }

    /// Bytes received so far from the current source.
    mutating func advance(to bytes: Int64) {
        let now = Date()
        if bytes < received { sample = nil } // a source started over
        received = bytes
        guard let sample else {
            self.sample = (now, bytes)
            return
        }
        let dt = now.timeIntervalSince(sample.at)
        guard dt >= 1 else { return }
        let rate = Double(bytes - sample.bytes) / dt
        bytesPerSecond = bytesPerSecond.map { 0.5 * $0 + 0.5 * rate } ?? rate
        self.sample = (now, bytes)
    }

    /// "12.3 MB / 55.2 MB · 22% · 180 KB/s · 4:05 left", parts omitted
    /// while unknown.
    var description: String {
        let got = ByteCountFormatter.string(fromByteCount: received, countStyle: .file)
        var parts: [String] = []
        if let total, total > 0 {
            let all = ByteCountFormatter.string(fromByteCount: total, countStyle: .file)
            let percent = Int(min(100, received * 100 / total))
            parts.append("\(got) / \(all)")
            parts.append("\(percent)%")
        } else {
            parts.append(got)
        }
        if let rate = bytesPerSecond {
            let speed = ByteCountFormatter.string(fromByteCount: Int64(rate), countStyle: .file)
            parts.append("\(speed)/s")
            if let total, total > received, rate > 0 {
                parts.append(String(localized: "\(Self.clock(Double(total - received) / rate)) left"))
            }
        }
        return parts.joined(separator: " · ")
    }

    var fraction: Double? {
        guard let total, total > 0 else { return nil }
        return min(1, Double(received) / Double(total))
    }

    /// "0:42", "4:05", "1:02:03".
    private static func clock(_ seconds: Double) -> String {
        let s = Int(seconds.rounded(.up))
        let h = s / 3600, m = s / 60 % 60, sec = s % 60
        return h > 0 ? String(format: "%d:%02d:%02d", h, m, sec) : String(format: "%d:%02d", m, sec)
    }
}

/// Feeds a ``TransferProgress`` from the download's own thread, at most
/// five times a second, on the main actor.
final class TransferMeter: @unchecked Sendable {
    private let lock = NSLock()
    private var drawnAt = Date.distantPast
    private let update: @MainActor (_ received: Int64?, _ total: Int64?) -> Void

    init(update: @escaping @MainActor (_ received: Int64?, _ total: Int64?) -> Void) {
        self.update = update
    }

    /// The size, known before the bytes: a new source, so the count restarts.
    var onTotal: @Sendable (Int64) -> Void {
        { [self] total in Task { @MainActor in self.update(0, total) } }
    }

    var progress: @Sendable (Int64) -> Void {
        { [self] bytes in
            lock.lock()
            let now = Date()
            let due = now.timeIntervalSince(drawnAt) >= 0.2
            if due { drawnAt = now }
            lock.unlock()
            if due { Task { @MainActor in self.update(bytes, nil) } }
        }
    }
}

/// A bar (a percentage when the size is known, moving otherwise) over
/// "12.3 MB / 55.2 MB · 22% · 180 KB/s · 4:05 left".
struct TransferProgressLine: View {
    let progress: TransferProgress

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            if let fraction = progress.fraction {
                ProgressView(value: fraction)
            } else {
                ProgressView().progressViewStyle(.linear)
            }
            Text(progress.description)
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
        }
    }
}
