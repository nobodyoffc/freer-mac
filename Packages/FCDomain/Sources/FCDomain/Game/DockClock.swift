import Foundation

/// What time a Square's DOCK thinks it is (GAME_SPEC §4: its clock runs the
/// games). The DOCK does not tell the time, but every item bounds it: an item
/// here now was stored before now, and one of ours was stored after we sent
/// it. This device's own clock is believed until those say it is wrong. Twin
/// of Android's `DockClock`.
struct DockClock {

    private var atLeast = Int64.min
    private var atMost = Int64.max

    /// An item stored at `dockTime` arrived when this device's clock said `now`.
    mutating func arrived(_ dockTime: Int64, now: Int64) {
        atLeast = max(atLeast, dockTime - now)
        if atLeast > atMost { atMost = atLeast } // our clock was set since: the newer word wins
    }

    /// Our own item, stored at `dockTime`, had left when this device's clock said `sentAt`.
    mutating func sent(_ dockTime: Int64, sentAt: Int64) {
        atMost = min(atMost, dockTime - sentAt)
        if atLeast > atMost { atLeast = atMost }
    }

    /// The DOCK's time when this device's clock says `now`.
    func at(_ now: Int64) -> Int64 {
        now + min(max(0, atLeast), atMost)
    }
}
