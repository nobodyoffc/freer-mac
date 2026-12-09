import XCTest
@testable import FCTransport

/// A manual millisecond clock.
private final class ManualClock: @unchecked Sendable {
    private let lock = NSLock()
    private var _now: Int64 = 1_000_000
    var now: Int64 {
        lock.lock(); defer { lock.unlock() }
        return _now
    }
    func advance(by ms: Int64) {
        lock.lock(); defer { lock.unlock() }
        _now += ms
    }
}

/// Random-loss tolerance in `CongestionControl` (FUDP3 §5.3; same rules
/// and cases as the Java `CongestionControlRandomLossTest`): a loss is
/// ignored only outside slow start, with no queue in the RTT and a low
/// recent loss rate; every other loss cuts the window as before.
final class CongestionControlRandomLossTests: XCTestCase {

    /// Past slow start, with ~1 MB resolved and no losses.
    private func inAvoidance(_ cc: CongestionControl = CongestionControl()) -> CongestionControl {
        XCTAssertTrue(cc.onLoss(smoothedRttMs: 400, minRttMs: 300)) // leaves slow start (cut)
        for _ in 0..<800 {
            cc.onSend(1300)
            cc.onAck(1300)
        }
        XCTAssertNotEqual(cc.state, .slowStart)
        return cc
    }

    func testLossWithoutQueueAndLowLossRateLeavesTheWindowAlone() {
        let cc = inAvoidance()
        let before = cc.congestionWindow
        cc.onLossDetected(1300)
        XCTAssertFalse(cc.onLoss(smoothedRttMs: 305, minRttMs: 300), "no queue, ~0.1% loss: random, no cut")
        XCTAssertEqual(cc.congestionWindow, before)
        XCTAssertEqual(cc.randomLosses, 1)
    }

    func testLossWithAQueueInTheRttCutsTheWindow() {
        let cc = inAvoidance()
        let before = cc.congestionWindow
        cc.onLossDetected(1300)
        XCTAssertTrue(cc.onLoss(smoothedRttMs: 400, minRttMs: 300), "100 ms of queue on a 300 ms path")
        XCTAssertEqual(cc.congestionWindow, Int64(Double(before) * 0.7))
    }

    func testHighLossRateCutsTheWindowEvenWithoutAQueue() {
        let cc = inAvoidance()
        cc.onLossDetected(100_000) // ~9% of the bytes resolved recently
        let before = cc.congestionWindow
        XCTAssertTrue(cc.onLoss(smoothedRttMs: 300, minRttMs: 300), "a policer: no queue but a high loss rate")
        XCTAssertLessThan(cc.congestionWindow, before)
    }

    func testSlowStartAlwaysEndsOnItsFirstLoss() {
        let cc = CongestionControl()
        for _ in 0..<100 {
            cc.onSend(1300)
            cc.onAck(1300)
        }
        let before = cc.congestionWindow
        XCTAssertTrue(cc.onLoss(smoothedRttMs: 300, minRttMs: 300))
        XCTAssertLessThan(cc.congestionWindow, before)
        XCTAssertNotEqual(cc.state, .slowStart)
    }

    func testUnknownLossRateCountsAsCongestion() {
        let cc = CongestionControl()
        XCTAssertTrue(cc.onLoss(smoothedRttMs: 400, minRttMs: 300)) // out of slow start, nothing resolved
        let before = cc.congestionWindow
        XCTAssertTrue(cc.onLoss(smoothedRttMs: 300, minRttMs: 300), "too few bytes to know the loss rate")
        XCTAssertLessThan(cc.congestionWindow, before)
    }

    func testALossLaterAckedComesOffTheLossRate() {
        let cc = inAvoidance()
        cc.onLossDetected(100_000)
        XCTAssertGreaterThan(cc.recentLossRate ?? 0, 0.05)
        cc.onSpuriousLoss(100_000)
        XCTAssertEqual(cc.recentLossRate ?? -1, 0, accuracy: 1e-9)
        cc.onSpuriousLoss(5_000) // never below zero
        XCTAssertEqual(cc.recentLossRate ?? -1, 0, accuracy: 1e-9)
    }

    func testWindowGrowsAtMostOneAndAHalfTimesPerRoundTrip() {
        let clock = ManualClock()
        let cc = CongestionControl(nowMs: { clock.now })
        XCTAssertTrue(cc.onLoss(smoothedRttMs: 400, minRttMs: 300)) // the CUBIC epoch starts now
        // 20 s with no further cut (random losses do not cut): the CUBIC
        // target runs far ahead of the window.
        clock.advance(by: 20_000)
        let before = cc.congestionWindow
        var acked: Int64 = 0
        while acked < before { // one window's worth of ACKs ≈ one round trip
            cc.onSend(1300)
            cc.onAck(1300)
            acked += 1300
        }
        XCTAssertLessThanOrEqual(cc.congestionWindow, before + before / 2 + 1300,
                                 "grew from \(before) to \(cc.congestionWindow) in one window")
    }

    func testResetClearsTheCounters() {
        let cc = inAvoidance()
        cc.onLoss(smoothedRttMs: 305, minRttMs: 300)
        XCTAssertGreaterThan(cc.randomLosses + cc.congestionCuts, 0)
        cc.reset()
        XCTAssertEqual(cc.randomLosses, 0)
        XCTAssertEqual(cc.congestionCuts, 0)
        XCTAssertNil(cc.recentLossRate)
    }

    func testQueueThresholdIsTheLargerOfTenMsAndAQuarterOfMinRtt() {
        XCTAssertTrue(CongestionControl.isRandomLoss(smoothedRttMs: 374, minRttMs: 300))  // 74 < 75
        XCTAssertFalse(CongestionControl.isRandomLoss(smoothedRttMs: 375, minRttMs: 300))
        XCTAssertTrue(CongestionControl.isRandomLoss(smoothedRttMs: 29, minRttMs: 20))    // 9 < max(10, 5)
        XCTAssertFalse(CongestionControl.isRandomLoss(smoothedRttMs: 30, minRttMs: 20))
        XCTAssertFalse(CongestionControl.isRandomLoss(smoothedRttMs: 300, minRttMs: 0))   // unknown
    }
}

/// How `TransferMachinery` feeds the recent loss rate (same cases as the
/// Java `LossRateCountingTest`): only gap-detected losses count, each
/// once, and a loss that is ACKed after all comes off again.
final class LossRateCountingTests: XCTestCase {

    private static let size = 1300

    private func frames(_ pn: Int64) -> [StreamFrame] {
        [StreamFrame(streamId: 4, offset: UInt64(pn) * 1000, data: Data([0x01]), fin: false)]
    }

    private func send(_ m: TransferMachinery, _ range: ClosedRange<Int64>) {
        for pn in range { m.sentPackets.recordSent(packetNumber: pn, frames: frames(pn), size: Self.size) }
    }

    private func ack(_ m: TransferMachinery, _ range: ClosedRange<Int64>) {
        let gen = AckGenerator()
        for pn in range { gen.onPacketReceived(pn) }
        m.processAckFrame(gen.generateAckFrame(maxBytes: .max)!)
    }

    func testGapLossCountsOnceAndALateAckTakesItOff() {
        let clock = ManualClock()
        let m = TransferMachinery(nowMs: { clock.now })
        send(m, 0...49)
        clock.advance(by: 30)
        ack(m, 10...49)                      // 0…9 missing behind 40 ACKed packets
        clock.advance(by: 80)                // older than the gap minimum age (~1 RTT)
        XCTAssertTrue(m.detectLostPackets().gapLoss)
        _ = m.detectLostPackets()            // detected again: still counted once
        XCTAssertEqual(m.congestion.recentLossRate ?? -1, 10.0 / 50, accuracy: 0.001)

        ack(m, 0...49)                       // they arrived after all (reordering)
        XCTAssertEqual(m.congestion.recentLossRate ?? -1, 0, accuracy: 1e-9)
    }

    func testLateAckAfterRetransmissionAlsoTakesTheLossOff() {
        let clock = ManualClock()
        let m = TransferMachinery(nowMs: { clock.now })
        send(m, 0...49)
        clock.advance(by: 30)
        ack(m, 10...49)
        clock.advance(by: 80)
        for record in m.detectLostPackets().packets {
            if let removed = m.sentPackets.removeForRetransmit(record.packetNumber) {
                m.congestion.onRetransmitRemove(removed.size) // what the retransmit loop does
            }
        }
        XCTAssertGreaterThan(m.congestion.recentLossRate ?? 0, 0.1)
        ack(m, 0...9)                        // the originals were only late
        XCTAssertEqual(m.congestion.recentLossRate ?? -1, 0, accuracy: 1e-9)
    }

    func testTimeoutOnlyLossIsNotCounted() {
        let clock = ManualClock()
        let m = TransferMachinery(minTimeThresholdMs: 50, nowMs: { clock.now })
        send(m, 0...29)
        clock.advance(by: 5)
        ack(m, 0...29)                       // 39 KB resolved, no loss
        send(m, 30...49)                     // then a stall: nothing ACKed past these
        clock.advance(by: 300)               // well past the timeout threshold
        let detection = m.detectLostPackets()
        XCTAssertEqual(detection.packets.count, 20, "all 20 expired by timeout")
        XCTAssertFalse(detection.gapLoss)
        XCTAssertEqual(m.congestion.recentLossRate ?? -1, 0, accuracy: 1e-9,
                       "a timeout (e.g. an RTT spike) must not raise the loss rate")
    }

    /// Out of slow start with ~1 MB resolved and no loss, via the controller only.
    private func warmController(_ m: TransferMachinery) {
        XCTAssertTrue(m.congestion.onLoss(smoothedRttMs: 400, minRttMs: 300))
        for _ in 0..<800 {
            m.congestion.onSend(Self.size)
            m.congestion.onAck(Self.size)
        }
    }

    func testARandomLossDoesNotHoldBackTheNextCongestionCut() {
        let clock = ManualClock()
        let m = TransferMachinery(nowMs: { clock.now })
        send(m, 0...9)
        clock.advance(by: 10)
        ack(m, 0...9)                        // RTT sample: srtt = minRtt, no queue
        warmController(m)
        XCTAssertFalse(m.trySignalLoss(), "no queue, low loss: random, no cut")
        m.congestion.onLossDetected(200_000) // now a high loss rate
        XCTAssertTrue(m.trySignalLoss(),
                      "the random loss a moment ago must not have started the once-per-second throttle")
        XCTAssertFalse(m.trySignalLoss(), "a real cut does start it")
    }

    func testWithoutAnRttSampleALossIsCongestion() {
        let m = TransferMachinery()          // nothing ever ACKed: no RTT sample
        warmController(m)
        let before = m.congestion.congestionWindow
        XCTAssertTrue(m.trySignalLoss(), "unknown RTT: the loss counts as congestion")
        XCTAssertLessThan(m.congestion.congestionWindow, before)
    }
}
