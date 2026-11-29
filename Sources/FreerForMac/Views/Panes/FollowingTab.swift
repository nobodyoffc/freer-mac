import SwiftUI
import FCDomain

/// The parts of a Publish pane's Following tab that are the same in all
/// five: the change chip, the status line, and the empty card.
///
/// The rows themselves stay each pane's own, so a followed record looks
/// and opens exactly like the same record under Discover.
enum FollowingTab {

    /// The chip a followed row carries for what changed. "New" only
    /// while unread: a backlog row is not news, and a read one has been
    /// seen. Updated stays, because a later reader wants to know the
    /// edition is not the one first published. Deleted is not here: the
    /// record's own Deleted chip already says it.
    static func chip(_ change: FollowedChange, unread: Bool) -> (String, Color)? {
        switch change {
        case .new: return unread ? (newLabel, .green) : nil
        case .updated: return (String(localized: "Updated"), .indigo)
        case .deleted: return nil
        }
    }

    /// Its own key: "New" alone is already the table's word for
    /// *create* (新建), which is not what this chip means.
    static var newLabel: String {
        String(localized: "following.chip.new", defaultValue: "New")
    }

    /// Who this kind follows, for the empty card and the status line.
    static func flagName(_ kind: FollowedKind) -> String {
        kind == .statement ? String(localized: "See statement") : String(localized: "See writings")
    }
}

/// "12 from contacts · 3 unread", Mark all read, and a spinner while a
/// check runs.
struct FollowingStatusLine: View {
    @Environment(AppState.self) private var appState
    let kind: FollowedKind
    let count: Int
    let unread: Int
    let markAllRead: () -> Void

    var body: some View {
        HStack(spacing: 10) {
            Text("\(count) from contacts you follow")
                .font(.caption).foregroundStyle(.secondary)
            if unread > 0 {
                Text("\(unread) unread")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.green)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(Capsule().fill(Color.green.opacity(0.15)))
                Button("Mark all read", action: markAllRead)
                    .buttonStyle(.link)
                    .font(.caption)
            }
            if appState.followingSyncing {
                ProgressView().controlSize(.mini)
                Text("Checking for new items…").font(.caption).foregroundStyle(.secondary)
            }
            Spacer(minLength: 0)
        }
    }
}

/// The Following tab with nothing in it.
struct FollowingEmptyContent: View {
    let kind: FollowedKind

    var body: some View {
        Label("Nothing from the contacts you follow", systemImage: "person.2.wave.2")
            .font(.headline)
        Text("Turn on \(FollowingTab.flagName(kind)) in a contact and their \(Self.noun(kind)) appear here. They are checked when you log in, and when you press Refresh on this tab. The first check for a contact brings their latest ten; after that, only what is new, updated or deleted.")
            .font(.callout)
            .foregroundStyle(.secondary)
    }

    private static func noun(_ kind: FollowedKind) -> String {
        switch kind {
        case .statement: return String(localized: "statements")
        case .text: return String(localized: "texts")
        case .image, .sound, .video: return kind.media!.plural
        }
    }
}
