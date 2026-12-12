import SwiftUI
import Observation
import FCUI

/// Results of actions that finished after the pane that started them was
/// left.
///
/// A pane reports a send, a carve or a transfer in its own banner, but the
/// pane's view is rebuilt each time the sidebar selection changes: one that
/// finished while the user was elsewhere wrote into a view that was gone,
/// and the txid or the error was never seen. Such a result comes here
/// instead, and shows at the bottom of the window until dismissed (a
/// failure) or for a while (a success). On screen, the pane's own banner
/// still says it, and nothing comes here.
@Observable
@MainActor
final class OutcomeCenter {
    struct Notice: Identifiable, Equatable {
        let id = UUID()
        /// Where it came from, to go back to.
        let pane: WalletPane?
        let text: String
        let isFailure: Bool
        /// What a click copies: the txid, say; else the text.
        let copyValue: String?
    }

    private(set) var notices: [Notice] = []
    /// Moves on when the session closes: a result of the old session that
    /// finishes later must not show in the next one, another vault's say.
    @ObservationIgnored private(set) var generation = 0
    /// More than this and the oldest go: a column of them would cover
    /// the pane.
    private static let limit = 4
    private static let successLifetime: Duration = .seconds(15)

    func post(_ notice: Notice, generation: Int) {
        guard generation == self.generation else { return }
        notices.append(notice)
        if notices.count > Self.limit { notices.removeFirst(notices.count - Self.limit) }
        guard !notice.isFailure else { return }
        let id = notice.id
        Task { [weak self] in
            try? await Task.sleep(for: Self.successLifetime)
            self?.dismiss(id)
        }
    }

    func dismiss(_ id: UUID) {
        notices.removeAll { $0.id == id }
    }

    /// The session is closing: its notices go, and so do any it has yet
    /// to post.
    func removeAll() {
        generation += 1
        notices.removeAll()
    }
}

/// Whether one pane view is on screen. A pane keeps one in `@State` and
/// marks it with ``SwiftUI/View/tracksPresence(_:)``; an action takes it
/// in an ``OutcomeRoute`` before its first `await`, so on finishing it
/// knows whether the view that started it is still there. One that has
/// been left and come back to is a new view, with a new presence.
@MainActor
final class PanePresence {
    fileprivate(set) var isOnScreen = false
}

extension View {
    func tracksPresence(_ presence: PanePresence) -> some View {
        onAppear { presence.isOnScreen = true }
            .onDisappear { presence.isOnScreen = false }
    }
}

/// Where an action's result goes: the pane's own banner while the view
/// that started it is on screen, else the window's notices. Take it when
/// the action starts, before anything is awaited.
@MainActor
struct OutcomeRoute {
    let presence: PanePresence
    let center: OutcomeCenter
    let pane: WalletPane?
    /// The center's generation when the action began.
    let generation: Int

    /// `inline` shows it in the pane; it runs only while the pane is there.
    func deliver(_ text: String, failure: Bool = false, copy: String? = nil, inline: () -> Void) {
        if presence.isOnScreen {
            inline()
        } else {
            center.post(.init(pane: pane, text: text, isFailure: failure, copyValue: copy), generation: generation)
        }
    }

    /// For a result with no banner of its own on screen, such as a failed
    /// chat send whose error line the user may not be looking at.
    var isOnScreen: Bool { presence.isOnScreen }
}

/// The window's notices, newest last, above the bottom edge of the pane.
struct OutcomeNoticesView: View {
    let center: OutcomeCenter
    let show: (WalletPane) -> Void

    var body: some View {
        if !center.notices.isEmpty {
            VStack(spacing: 6) {
                ForEach(center.notices) { notice in
                    row(notice)
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
        }
    }

    private func row(_ notice: OutcomeCenter.Notice) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Image(systemName: notice.isFailure ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                .foregroundStyle(notice.isFailure ? .orange : .green)
            VStack(alignment: .leading, spacing: 2) {
                if let pane = notice.pane {
                    Text(pane.title).font(.caption.bold()).foregroundStyle(.secondary)
                }
                Text(notice.text)
                    .font(.callout)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .copiesOnClick(notice.copyValue ?? notice.text,
                                   help: notice.copyValue == nil ? nil : String(localized: "Click to copy the txid"))
            }
            if let pane = notice.pane {
                Button("Show") {
                    center.dismiss(notice.id)
                    show(pane)
                }
                .controlSize(.small)
            }
            Button {
                center.dismiss(notice.id)
            } label: {
                Image(systemName: "xmark.circle.fill")
            }
            .buttonStyle(.plain)
            .foregroundStyle(.secondary)
            .help("Dismiss")
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).stroke(Color.primary.opacity(0.08)))
    }
}
