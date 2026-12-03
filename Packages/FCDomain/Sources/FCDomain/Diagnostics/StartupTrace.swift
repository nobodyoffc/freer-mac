import Foundation
import os

/// A timeline of one unlock, in the System log under ``SystemSource/startup``:
/// each step with the milliseconds since ``begin()``, so how long new
/// messages took to arrive can be read rather than guessed.
///
/// Steps reported more than ``window`` after the unlock are dropped, so
/// later work that runs through the same code does not pollute it.
public final class StartupTrace: @unchecked Sendable {

    public static let shared = StartupTrace()

    public static let window: TimeInterval = 120

    /// The same lines in the unified log, so a timeline can be read from
    /// outside the app: `log show --predicate 'category == "Startup"'`.
    private static let osLog = Logger(subsystem: "cash.freer", category: "Startup")

    private let lock = NSLock()
    private var start: Date?
    private var marked: Set<String> = []

    public init() {}

    /// Start a new timeline: a main has just been unlocked.
    public func begin() {
        lock.lock()
        start = Date()
        marked.removeAll()
        lock.unlock()
        SystemLog.shared.info(SystemSource.startup, "+0 ms unlock: opening the session")
        Self.osLog.notice("+0 ms unlock: opening the session")
    }

    public func mark(_ step: String, detail: String? = nil) {
        lock.lock()
        let begun = start
        lock.unlock()
        guard let begun else { return }
        let elapsed = Date().timeIntervalSince(begun)
        guard elapsed <= Self.window else { return }
        let line = "+\(Int(elapsed * 1000)) ms \(step)"
        SystemLog.shared.info(SystemSource.startup, line, detail: detail)
        Self.osLog.notice("\(line, privacy: .public)\(detail.map { " — " + $0 } ?? "", privacy: .public)")
    }

    /// ``mark(_:detail:)`` only the first time `key` is seen in this timeline.
    public func markOnce(_ key: String, _ step: String, detail: String? = nil) {
        lock.lock()
        let first = start != nil && marked.insert(key).inserted
        lock.unlock()
        if first { mark(step, detail: detail) }
    }
}
