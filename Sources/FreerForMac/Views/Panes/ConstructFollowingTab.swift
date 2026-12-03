import SwiftUI
import FCDomain

/// One Construct pane's Following tab: the app, service, protocol or code
/// records of the contacts you follow, from ``ConstructFollowingStore``.
///
/// **The chain is read only when asked**: the first time the tab shows
/// in a pane that has just opened, and from its Refresh. Nothing reads
/// it at login or in the background — a pane that stays closed costs
/// nothing.
@MainActor
@Observable
final class ConstructFollowingModel<R: FollowableConstruct> {
    let kind: ConstructKind
    private(set) var rows: [FollowedConstruct<R>] = []
    private(set) var syncing = false
    private(set) var syncError: String?
    /// Whether this pane has read the chain since it opened.
    private var synced = false

    init(kind: ConstructKind) {
        self.kind = kind
    }

    func load(_ session: ActiveSession) {
        rows = (try? session.constructFollowing.list(kind, as: R.self)) ?? []
    }

    var records: [R] { rows.map(\.record) }

    var unread: Int { rows.filter(\.unread).count }

    func followed(_ id: String?) -> FollowedConstruct<R>? {
        guard let id else { return nil }
        return rows.first { $0.record.followId == id }
    }

    /// Read the chain, unless this pane already has since it opened.
    func syncIfFirst(_ session: ActiveSession) async {
        guard !synced else { return }
        await sync(session)
    }

    /// Read the chain now — the tab's Refresh.
    func sync(_ session: ActiveSession) async {
        guard !syncing else { return }
        syncing = true
        defer { syncing = false }
        do {
            _ = try await session.constructFollowingSync.run(kind, as: R.self)
            syncError = nil
        } catch {
            syncError = String(describing: error)
        }
        synced = true
        load(session)
    }

    func markRead(_ session: ActiveSession, id: String?) {
        guard let id, (try? session.constructFollowing.markRead(kind, id: id, as: R.self)) == true else { return }
        load(session)
    }

    func markAllRead(_ session: ActiveSession) {
        try? session.constructFollowing.markAllRead(kind, as: R.self)
        load(session)
    }
}

enum ConstructFollowingTab {

    /// The row's chip for what changed. Stopped needs none: the row's
    /// own state chip already says Stopped or Closed.
    static func chip(_ change: ConstructChange, unread: Bool) -> (String, Color)? {
        switch change {
        case .new: return unread ? (FollowingTab.newLabel, .green) : nil
        case .updated: return (String(localized: "Updated"), .indigo)
        case .stopped: return nil
        }
    }
}

struct ConstructFollowingStatusLine<R: FollowableConstruct>: View {
    let model: ConstructFollowingModel<R>
    let markAllRead: () -> Void

    var body: some View {
        HStack(spacing: 10) {
            Text("\(model.rows.count) from contacts you follow")
                .font(.caption).foregroundStyle(.secondary)
            if model.unread > 0 {
                Text("\(model.unread) unread")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.green)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(Capsule().fill(Color.green.opacity(0.15)))
                Button("Mark all read", action: markAllRead)
                    .buttonStyle(.link)
                    .font(.caption)
            }
            if model.syncing {
                ProgressView().controlSize(.mini)
                Text("Checking for new items…").font(.caption).foregroundStyle(.secondary)
            } else if model.syncError != nil {
                Text("Couldn't reach the chain — showing what was kept")
                    .font(.caption).foregroundStyle(.orange)
            }
            Spacer(minLength: 0)
        }
    }
}

struct ConstructFollowingRefresh<R: FollowableConstruct>: View {
    let model: ConstructFollowingModel<R>
    let session: ActiveSession

    var body: some View {
        Button {
            Task { await model.sync(session) }
        } label: {
            if model.syncing {
                ProgressView().controlSize(.small)
            } else {
                Label("Refresh", systemImage: "arrow.clockwise")
            }
        }
        .disabled(model.syncing)
        .help("Check the chain for what the contacts you follow have changed")
    }
}

struct ConstructFollowingEmptyContent: View {
    let kind: ConstructKind

    var body: some View {
        Label("Nothing from the contacts you follow", systemImage: "person.2.wave.2")
            .font(.headline)
        Text("Turn on \(String(localized: "See writings")) in a contact and the \(noun) they register appear here, new and changed ones first. They are checked when this pane opens, and when you press Refresh — never in the background. The first check for a contact brings their latest ten.")
            .font(.callout)
            .foregroundStyle(.secondary)
    }

    private var noun: String {
        switch kind {
        case .app: return String(localized: "apps")
        case .service: return String(localized: "services")
        case .protocol: return String(localized: "protocols")
        case .code: return String(localized: "code records")
        }
    }
}
