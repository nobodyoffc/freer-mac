import Foundation
import Observation

/// Uploads and downloads that outlive the pane that started them.
///
/// A pane's view is rebuilt each time the sidebar selection changes, so a
/// transfer whose progress lived in it went on unseen once the user looked
/// away, and on return its button was live again: a second upload of the
/// same file could start, and be paid for twice. Here each transfer has a
/// key; a pane shows whatever is running under its keys, and starting a
/// key that is already running joins it instead of starting another.
///
/// Held by ``AppState`` for the open session; locking cancels them all.
@Observable
@MainActor
final class TransferCenter {
    struct Transfer: Identifiable, Equatable {
        let id: String
        /// What is going: a file name, or "3 files".
        var name: String
        let direction: Direction
        /// Before any bytes: "Encrypting…", or the file now going.
        var phase: String?
        var progress = TransferProgress()
    }

    enum Direction: Equatable { case upload, download }

    struct JoinMismatch: Error {}

    private(set) var transfers: [String: Transfer] = [:]
    @ObservationIgnored private var tasks: [String: Task<any Sendable, Error>] = [:]

    func transfer(_ key: String) -> Transfer? { transfers[key] }
    /// Observed, unlike the tasks, so a view redraws when one starts or ends.
    func isActive(_ key: String) -> Bool { transfers[key] != nil }

    /// Runs `work` under `key`, or, when `key` is already running, waits
    /// for that run and returns its result. The work is not the caller's
    /// child: it goes on when the view that started it is gone.
    func run<T: Sendable>(
        _ key: String,
        name: String,
        direction: Direction,
        total: Int64? = nil,
        phase: String? = nil,
        _ work: @escaping @MainActor @Sendable (TransferReporter) async throws -> T
    ) async throws -> T {
        if let running = tasks[key] {
            guard let value = try await running.value as? T else { throw JoinMismatch() }
            return value
        }
        var transfer = Transfer(id: key, name: name, direction: direction, phase: phase)
        transfer.progress.restart(total: total)
        transfers[key] = transfer
        let reporter = TransferReporter(key: key, center: self)
        let task = Task<any Sendable, Error> { @MainActor in try await work(reporter) }
        tasks[key] = task
        defer {
            tasks[key] = nil
            transfers[key] = nil
        }
        guard let value = try await task.value as? T else { throw JoinMismatch() }
        return value
    }

    /// The session is closing: nothing more goes or comes.
    func cancelAll() {
        for task in tasks.values { task.cancel() }
        tasks.removeAll()
        transfers.removeAll()
    }

    fileprivate func update(_ key: String, _ change: (inout Transfer) -> Void) {
        guard var t = transfers[key] else { return }
        change(&t)
        transfers[key] = t
    }
}

/// How a transfer's work tells its ``TransferCenter`` where it stands.
/// Safe from any thread; byte counts reach the view at most five times a
/// second.
final class TransferReporter: @unchecked Sendable {
    private let key: String
    private weak var center: TransferCenter?
    private let lock = NSLock()
    private var drawnAt = Date.distantPast

    fileprivate init(key: String, center: TransferCenter) {
        self.key = key
        self.center = center
    }

    /// A step with no bytes to count yet, such as "Encrypting…"; nil clears it.
    func phase(_ text: String?) {
        post { $0.phase = text }
    }

    /// A new file or source: the count starts again from zero.
    func begin(name: String? = nil, phase: String? = nil, total: Int64?) {
        post {
            if let name { $0.name = name }
            $0.phase = phase
            $0.progress.restart(total: total)
        }
    }

    /// Bytes so far, and the total when the source says it.
    func progress(_ bytes: Int64, of total: Int64? = nil) {
        guard due() else { return }
        post {
            if let total, total > 0, $0.progress.total != total { $0.progress.resize(total: total) }
            $0.phase = nil
            $0.progress.advance(to: bytes)
        }
    }

    /// For APIs that report `(sent, total)`.
    var sent: @Sendable (Int64, Int64) -> Void {
        { [self] sent, total in progress(sent, of: total) }
    }

    /// For APIs that report bytes received only.
    var received: @Sendable (Int64) -> Void {
        { [self] bytes in progress(bytes) }
    }

    private func due() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        let now = Date()
        guard now.timeIntervalSince(drawnAt) >= 0.2 else { return false }
        drawnAt = now
        return true
    }

    private func post(_ change: @escaping @Sendable (inout TransferCenter.Transfer) -> Void) {
        let key = self.key
        Task { @MainActor [weak center] in center?.update(key, change) }
    }
}
