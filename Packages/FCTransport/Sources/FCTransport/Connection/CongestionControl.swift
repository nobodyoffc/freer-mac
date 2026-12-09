import Foundation

/// CUBIC-based congestion control. Port of
/// `FC-AJDK/.../fudp/congestion/CongestionControl.java`.
///
/// The CUBIC growth function operates on the window measured in
/// PACKETS (MSS units), per RFC 8312 — running it on a byte-denominated
/// window makes K come out in the tens of seconds, freezing growth
/// between losses (see the Java header comment for the field history).
///
/// The window is in bytes; `bytesInFlight` is reserved by `onSend`/
/// `trySend` and released by `onAck` (with growth) or
/// `onRetransmitRemove` (without growth — the retransmitted copy
/// re-reserves its own bytes).
public final class CongestionControl: @unchecked Sendable {

    public enum State: String, Sendable {
        case slowStart
        case congestionAvoidance
        case recovery
    }

    // Same constants as the Java implementation.
    public static let initialWindow: Int64 = 120_000
    public static let minWindow: Int64 = 14_400          // ~10 packets at 1350 B MTU
    public static let maxWindow: Int64 = 100_000_000     // 100 MB
    private static let mss: Double = 1350.0
    private static let beta: Double = 0.7
    private static let cubicC: Double = 0.4

    // Random-loss tolerance (FUDP3 §5.3; same rules as the Java
    // implementation). On radio and cross-border paths packets are lost
    // at a steady rate unrelated to the sending rate; cutting by beta on
    // each such loss drove a download from ~700 KB/s to ~90 KB/s (China
    // mainland mobile network to a Singapore server, ~2% loss,
    // 2026-12-09). A loss outside slow start is taken for random — and
    // leaves the window and CUBIC epoch untouched — only when BOTH
    // congestion signals are absent: no queue in the RTT (srtt − minRtt
    // below max(10 ms, minRtt/4), after Veno) and a low recent loss rate
    // (at most 5% of the bytes resolved in the last 1–2 s, over at least
    // 30 KB, after BBRv2 — this is what sees a policer). Even a mild cut
    // restarts the epoch at the flat start of the cubic curve, which
    // froze the window, so a random loss changes nothing but a counter.
    private static let randomLossMinQueueMs: Int64 = 10
    private static let lossTolerance: Double = 0.05
    private static let lossRateMinBytes: Int64 = 30_000
    private static let lossRateBucketMs: Int64 = 1000

    private let lock = NSLock()
    private var _congestionWindow: Int64 = CongestionControl.initialWindow
    private var _ssthresh: Int64 = .max
    private var _bytesInFlight: Int64 = 0
    private var _wMax: Int64 = 0
    private var _epochStartMs: Int64
    private var _state: State = .slowStart
    private var _randomLosses: Int64 = 0
    private var _congestionCuts: Int64 = 0
    // Loss rate over two 1 s buckets (current + previous).
    private var bucketStartMs: Int64 = 0
    private var ackedCur: Int64 = 0, lostCur: Int64 = 0
    private var ackedPrev: Int64 = 0, lostPrev: Int64 = 0

    /// Injectable clock so unit tests can drive the cubic time axis.
    private let nowMs: @Sendable () -> Int64

    public init(nowMs: @escaping @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }) {
        self.nowMs = nowMs
        self._epochStartMs = nowMs()
    }

    /// Bytes acknowledged: release them from the flight and grow the window.
    public func onAck(_ ackedBytes: Int) {
        lock.lock(); defer { lock.unlock() }
        rollBucketsLocked()
        ackedCur += Int64(ackedBytes)
        _bytesInFlight -= Int64(ackedBytes)
        if _bytesInFlight < 0 { _bytesInFlight = 0 }

        switch _state {
        case .slowStart:
            _congestionWindow += Int64(ackedBytes)
            if _congestionWindow >= _ssthresh {
                _state = .congestionAvoidance
                _epochStartMs = nowMs()
                _wMax = _congestionWindow
            }
        case .congestionAvoidance, .recovery:
            // CUBIC in MSS units: K = cbrt(wMax·(1−β)/C);
            // W(t) = C·(t−K)³ + wMax. Reno floor keeps the flat region
            // moving; per-ACK growth is capped at HALF the ACKed byte
            // count, so the window grows at most 1.5× per round trip
            // (RFC 9438 §4.2). A target far ahead of the window — after
            // an idle period, or a long epoch with no congestion cut
            // (random losses do not cut) — would otherwise grow it at the
            // slow-start rate, doubling every round trip.
            let t = Double(nowMs() - _epochStartMs) / 1000.0
            let wMaxPkts = Double(_wMax) / CongestionControl.mss
            let k = cbrt(wMaxPkts * (1 - CongestionControl.beta) / CongestionControl.cubicC)
            let targetPkts = CongestionControl.cubicC * pow(t - k, 3) + wMaxPkts
            // `t` is wall-clock seconds since the epoch began and the
            // growth term is cubic in it, so a clock that jumps forward
            // — NTP correcting a stale VM, a laptop waking with a
            // resynced date — sends this past what an Int64 holds, and
            // the conversion traps rather than saturating. The window
            // is clamped to `maxWindow` two lines later regardless, so
            // there is nothing to lose by saturating here.
            let targetBytes = targetPkts * CongestionControl.mss
            let target: Int64
            if targetBytes.isFinite {
                target = Int64(targetBytes.clamped(to: -9e18...9e18))
            } else {
                target = targetBytes > 0 ? CongestionControl.maxWindow : 0
            }

            let renoIncrement = max(Int64(1),
                Int64(CongestionControl.mss * Double(ackedBytes) / Double(max(1, _congestionWindow))))

            var growth = max(renoIncrement, target - _congestionWindow)
            growth = min(growth, max(Int64(1), Int64(ackedBytes) / 2))
            if growth > 0 {
                _congestionWindow += growth
            }

            if _state == .recovery {
                _state = .congestionAvoidance
            }
        }

        _congestionWindow = min(_congestionWindow, CongestionControl.maxWindow)
    }

    /// Gap-detected loss. Taken for random — no cut, epoch untouched —
    /// only outside slow start, with no queue in the RTT and a known,
    /// tolerable recent loss rate; otherwise multiplicative decrease,
    /// floor at `minWindow`. `minRttMs` ≤ 0 means unknown (no RTT sample
    /// yet): the loss counts as congestion.
    ///
    /// - Returns: true if the window was cut.
    @discardableResult
    public func onLoss(smoothedRttMs: Int64, minRttMs: Int64) -> Bool {
        lock.lock(); defer { lock.unlock() }
        rollBucketsLocked()
        if _state != .slowStart,
           CongestionControl.isRandomLoss(smoothedRttMs: smoothedRttMs, minRttMs: minRttMs),
           lossRateTolerableLocked() {
            _randomLosses += 1
            return false
        }
        _wMax = _congestionWindow
        _congestionWindow = Int64(Double(_congestionWindow) * CongestionControl.beta)
        _congestionWindow = max(_congestionWindow, CongestionControl.minWindow)
        _ssthresh = _congestionWindow
        _state = .recovery
        _epochStartMs = nowMs()
        _congestionCuts += 1
        return true
    }

    /// No queue in the RTT: srtt − minRtt below max(10 ms, minRtt/4).
    static func isRandomLoss(smoothedRttMs: Int64, minRttMs: Int64) -> Bool {
        guard minRttMs > 0, smoothedRttMs > 0 else { return false }
        let queueMs = smoothedRttMs - minRttMs
        return queueMs < max(CongestionControl.randomLossMinQueueMs, minRttMs / 4)
    }

    /// A packet's loss was first detected by an ACK gap: its bytes count
    /// toward the recent loss rate (once per packet). Timeout-only losses
    /// are not reported — one RTT spike expires a whole flight
    /// spuriously. Does not touch the flight or the window.
    public func onLossDetected(_ lostBytes: Int) {
        lock.lock(); defer { lock.unlock() }
        rollBucketsLocked()
        lostCur += Int64(lostBytes)
    }

    /// A packet counted by `onLossDetected` was ACKed after all
    /// (reordering): its bytes come off the recent loss count.
    public func onSpuriousLoss(_ bytes: Int) {
        lock.lock(); defer { lock.unlock() }
        rollBucketsLocked()
        let fromCur = min(Int64(bytes), lostCur)
        lostCur -= fromCur
        lostPrev -= min(Int64(bytes) - fromCur, lostPrev)
    }

    /// Recent loss rate (0…1), or nil if too few bytes were resolved.
    public var recentLossRate: Double? {
        lock.lock(); defer { lock.unlock() }
        rollBucketsLocked()
        let lost = lostCur + lostPrev
        let total = lost + ackedCur + ackedPrev
        return total < CongestionControl.lossRateMinBytes ? nil : Double(lost) / Double(total)
    }

    public var randomLosses: Int64 {
        lock.lock(); defer { lock.unlock() }
        return _randomLosses
    }

    public var congestionCuts: Int64 {
        lock.lock(); defer { lock.unlock() }
        return _congestionCuts
    }

    /// Loss rate is known (enough bytes resolved) and at most the tolerance. Caller holds `lock`.
    private func lossRateTolerableLocked() -> Bool {
        let lost = lostCur + lostPrev
        let total = lost + ackedCur + ackedPrev
        if total < CongestionControl.lossRateMinBytes { return false }
        return Double(lost) <= CongestionControl.lossTolerance * Double(total)
    }

    /// Caller holds `lock`.
    private func rollBucketsLocked() {
        let now = nowMs()
        if now - bucketStartMs < CongestionControl.lossRateBucketMs { return }
        if now - bucketStartMs < 2 * CongestionControl.lossRateBucketMs {
            ackedPrev = ackedCur
            lostPrev = lostCur
        } else {
            ackedPrev = 0
            lostPrev = 0
        }
        ackedCur = 0
        lostCur = 0
        bucketStartMs = now
    }

    /// Bytes handed to the network (reserve flight space).
    public func onSend(_ sentBytes: Int) {
        lock.lock(); defer { lock.unlock() }
        _bytesInFlight += Int64(sentBytes)
    }

    /// A tracked packet was pulled for retransmission (not ACKed): release
    /// its bytes WITHOUT window growth. The retransmitted copy re-reserves
    /// via `onSend`, so flight accounting never leaks.
    public func onRetransmitRemove(_ removedBytes: Int) {
        lock.lock(); defer { lock.unlock() }
        _bytesInFlight -= Int64(removedBytes)
        if _bytesInFlight < 0 { _bytesInFlight = 0 }
    }

    /// Atomic canSend + onSend.
    public func trySend(_ bytes: Int) -> Bool {
        lock.lock(); defer { lock.unlock() }
        if _bytesInFlight + Int64(bytes) <= _congestionWindow {
            _bytesInFlight += Int64(bytes)
            return true
        }
        return false
    }

    public func canSend(_ bytes: Int) -> Bool {
        lock.lock(); defer { lock.unlock() }
        return _bytesInFlight + Int64(bytes) <= _congestionWindow
    }

    public var availableWindow: Int64 {
        lock.lock(); defer { lock.unlock() }
        return max(0, _congestionWindow - _bytesInFlight)
    }

    public var congestionWindow: Int64 {
        lock.lock(); defer { lock.unlock() }
        return _congestionWindow
    }

    public var bytesInFlight: Int64 {
        lock.lock(); defer { lock.unlock() }
        return _bytesInFlight
    }

    public var state: State {
        lock.lock(); defer { lock.unlock() }
        return _state
    }

    public func reset() {
        lock.lock(); defer { lock.unlock() }
        _congestionWindow = CongestionControl.initialWindow
        _ssthresh = .max
        _bytesInFlight = 0
        _state = .slowStart
        _epochStartMs = nowMs()
        bucketStartMs = 0
        ackedCur = 0; lostCur = 0; ackedPrev = 0; lostPrev = 0
        _randomLosses = 0
        _congestionCuts = 0
    }
}


private extension Double {
    func clamped(to range: ClosedRange<Double>) -> Double {
        Swift.min(Swift.max(self, range.lowerBound), range.upperBound)
    }
}
