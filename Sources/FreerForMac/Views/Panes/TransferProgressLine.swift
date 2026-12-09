import SwiftUI

/// A download's state as a view sees it: bytes so far, the size when a
/// source said it, and when it started (for the speed).
struct TransferProgress: Equatable {
    var received: Int64 = 0
    var total: Int64?
    var started = Date()

    /// "12.3 MB / 55.2 MB · 22% · 180 KB/s", or "12.3 MB · 180 KB/s"
    /// while the size is unknown.
    var description: String {
        let got = ByteCountFormatter.string(fromByteCount: received, countStyle: .file)
        let elapsed = Date().timeIntervalSince(started)
        let rate = elapsed > 0 ? Int64(Double(received) / elapsed) : 0
        let speed = ByteCountFormatter.string(fromByteCount: rate, countStyle: .file)
        if let total, total > 0 {
            let all = ByteCountFormatter.string(fromByteCount: total, countStyle: .file)
            let percent = Int(min(100, received * 100 / total))
            return "\(got) / \(all) · \(percent)% · \(speed)/s"
        }
        return "\(got) · \(speed)/s"
    }

    var fraction: Double? {
        guard let total, total > 0 else { return nil }
        return min(1, Double(received) / Double(total))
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
/// "12.3 MB / 55.2 MB · 22% · 180 KB/s".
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
