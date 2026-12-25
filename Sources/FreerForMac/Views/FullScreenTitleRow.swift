import AppKit
import OSLog
import SwiftUI

/// In full screen macOS shows the title row in a window of its own, and after
/// a long time out of sight (another Space, the display off) that row could
/// come back blank. Whenever the window is seen again after a while, the row
/// is taken away and put back, which makes macOS draw it anew.
struct FullScreenTitleRow: NSViewRepresentable {
    func makeNSView(context: Context) -> NSView { Hook() }
    func updateNSView(_ nsView: NSView, context: Context) {}

    /// Shorter absences never showed the fault, and are left alone.
    static let longAway: Duration = .seconds(60)

    final class Hook: NSView {
        private static let log = Logger(subsystem: "cash.freer.FreerForMac", category: "window")
        private var observer: NSObjectProtocol?
        private var hiddenSince: ContinuousClock.Instant?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            if let observer { NotificationCenter.default.removeObserver(observer) }
            observer = nil
            hiddenSince = nil
            guard let window else { return }
            observer = NotificationCenter.default.addObserver(
                forName: NSWindow.didChangeOcclusionStateNotification, object: window, queue: .main
            ) { [weak self] _ in
                MainActor.assumeIsolated { self?.occlusionChanged() }
            }
        }

        deinit {
            if let observer { NotificationCenter.default.removeObserver(observer) }
        }

        private func occlusionChanged() {
            guard let window else { return }
            guard window.occlusionState.contains(.visible) else {
                if hiddenSince == nil { hiddenSince = .now }
                return
            }
            guard let since = hiddenSince else { return }
            hiddenSince = nil
            let away = ContinuousClock.now - since
            guard away >= FullScreenTitleRow.longAway, window.styleMask.contains(.fullScreen) else { return }
            Self.log.notice("Full-screen title row redrawn after \(away.components.seconds, privacy: .public) s out of sight")
            Self.redraw(window)
        }

        /// Off, then on in a later pass: both in one pass would cancel out.
        static func redraw(_ window: NSWindow) {
            guard let toolbar = window.toolbar, toolbar.isVisible else { return }
            toolbar.isVisible = false
            DispatchQueue.main.async { toolbar.isVisible = true }
        }
    }
}
