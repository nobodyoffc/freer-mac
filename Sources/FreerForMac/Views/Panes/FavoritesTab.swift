import SwiftUI
import FCDomain

/// One pane's favorites: the ordered list, which ids are in it, and the
/// actions every pane offers on them. The rows themselves stay each
/// pane's own, so a favorite looks and opens exactly like the same
/// record on any other tab. Rules in FAVORITES_SPEC.md.
@MainActor
@Observable
final class FavoritesModel {
    let kind: FavoriteKind
    private(set) var items: [Favorite] = []
    private(set) var ids: Set<String> = []
    private(set) var refreshing = false
    /// The last refresh failed; what is shown is what was kept.
    private(set) var refreshError: String?

    init(kind: FavoriteKind) {
        self.kind = kind
    }

    func load(_ session: ActiveSession) {
        items = (try? session.favorites.list(kind)) ?? []
        ids = Set(items.map(\.id))
    }

    /// The favorites as the pane's record type, in the user's order.
    func records<R: Decodable>(as type: R.Type) -> [R] {
        items.compactMap { $0.record(as: type) }
    }

    func isMissing(_ id: String) -> Bool {
        items.first { $0.id == id }?.missing == true
    }

    func contains(_ id: String) -> Bool { ids.contains(id) }

    /// Adds or removes one record; returns the note the pane shows.
    @discardableResult
    func toggle<R: Encodable>(_ session: ActiveSession, id: String, record: R) -> String {
        defer { load(session) }
        if ids.contains(id) {
            try? session.favorites.remove(kind, id: id)
            return String(localized: "Removed from Favorites.")
        }
        switch (try? session.favorites.add(kind, id: id, record: record)) ?? .full {
        case .added, .already:
            return String(localized: "Added to Favorites.")
        case .full:
            return Self.fullNote
        }
    }

    /// Adds several, the first given on top; returns the note.
    @discardableResult
    func add<R: Encodable>(_ session: ActiveSession, records: [(id: String, record: R)]) -> String {
        defer { load(session) }
        guard let result = try? session.favorites.add(kind, records: records) else {
            return Self.fullNote
        }
        if result.full { return Self.fullNote }
        return String(localized: "Added \(result.added) to Favorites.")
    }

    func remove(_ session: ActiveSession, id: String) {
        try? session.favorites.remove(kind, id: id)
        load(session)
    }

    /// Moves `id` to just before `target` (to the end when nil).
    func move(_ session: ActiveSession, id: String, before target: String?) {
        guard id != target, ids.contains(id) else { return }
        var order = items.map(\.id).filter { $0 != id }
        if let target, let i = order.firstIndex(of: target) {
            order.insert(id, at: i)
        } else {
            order.append(id)
        }
        try? session.favorites.reorder(kind, ids: order)
        load(session)
    }

    func moveBy(_ session: ActiveSession, id: String, offset: Int) {
        let order = items.map(\.id)
        guard let i = order.firstIndex(of: id) else { return }
        let j = i + offset
        guard j >= 0, j < order.count else { return }
        if offset < 0 {
            move(session, id: id, before: order[j])
        } else {
            move(session, id: id, before: j + 1 < order.count ? order[j + 1] : nil)
        }
    }

    func moveToTop(_ session: ActiveSession, id: String) {
        move(session, id: id, before: items.first?.id)
    }

    /// Shows what is kept, then reads it all again from the chain.
    func refresh<R: Codable>(_ session: ActiveSession, as type: R.Type) async {
        load(session)
        guard !items.isEmpty, !refreshing else { return }
        refreshing = true
        defer { refreshing = false }
        do {
            try await session.favoritesService.refresh(kind, as: type, store: session.favorites)
            refreshError = nil
        } catch {
            refreshError = String(describing: error)
        }
        load(session)
    }

    private static var fullNote: String {
        String(localized: "This list already has \(FavoritesStore.maxPerKind) favorites. Remove one first.")
    }
}

/// "12 favorites", the refresh spinner, and the failure line.
struct FavoritesStatusLine: View {
    let model: FavoritesModel
    let filtering: Bool

    var body: some View {
        HStack(spacing: 10) {
            Text("\(model.items.count) favorites — kept only on this device")
                .font(.caption).foregroundStyle(.secondary)
            if model.refreshing {
                ProgressView().controlSize(.mini)
                Text("Checking the chain…").font(.caption).foregroundStyle(.secondary)
            } else if model.refreshError != nil {
                Text("Couldn't reach the chain — showing what was kept")
                    .font(.caption).foregroundStyle(.orange)
            } else if !filtering && model.items.count > 1 {
                Text("Drag a row to reorder")
                    .font(.caption).foregroundStyle(.tertiary)
            }
            Spacer(minLength: 0)
        }
    }
}

/// The Favorites tab with nothing in it.
struct FavoritesEmptyContent: View {
    var body: some View {
        Label("No favorites yet", systemImage: "bookmark")
            .font(.headline)
        Text("Choose Add to Favorites on any published record — from its row's bookmark or its menu — and it is kept here, in the order you drag it into. Favorites stay on this device: nothing is carved or uploaded, and each one is checked against the chain when this tab opens.")
            .font(.callout)
            .foregroundStyle(.secondary)
    }
}

/// The bookmark in a row's action strip.
struct FavoriteToggle<R: Encodable>: View {
    let model: FavoritesModel
    let session: ActiveSession
    let id: String
    let record: R
    var onNote: (String) -> Void = { _ in }

    var body: some View {
        let on = model.contains(id)
        Button {
            onNote(model.toggle(session, id: id, record: record))
        } label: {
            Label(on ? "Favorited" : "Favorite", systemImage: on ? "bookmark.fill" : "bookmark")
        }
        .controlSize(.regular)
        .help(on ? "Remove from Favorites" : "Add to Favorites — kept only on this device")
    }
}

/// The favorites entries of a row's context menu.
struct FavoriteMenuItems<R: Encodable>: View {
    let model: FavoritesModel
    let session: ActiveSession
    let id: String
    let record: R
    /// True on the Favorites tab, where the move entries apply.
    let ordering: Bool
    var onNote: (String) -> Void = { _ in }

    var body: some View {
        if model.contains(id) {
            Button("Remove from Favorites") { onNote(model.toggle(session, id: id, record: record)) }
            if ordering {
                Button("Move to Top") { model.moveToTop(session, id: id) }
                Button("Move Up") { model.moveBy(session, id: id, offset: -1) }
                Button("Move Down") { model.moveBy(session, id: id, offset: 1) }
            }
        } else {
            Button("Add to Favorites") { onNote(model.toggle(session, id: id, record: record)) }
        }
        Divider()
    }
}

private struct FavoriteReorderModifier: ViewModifier {
    let model: FavoritesModel
    let session: ActiveSession
    let id: String
    let enabled: Bool

    func body(content: Content) -> some View {
        if enabled {
            content
                .draggable(FavoritesTab.dragPrefix + id)
                .dropDestination(for: String.self) { dropped, _ in
                    guard let payload = dropped.first, payload.hasPrefix(FavoritesTab.dragPrefix) else {
                        return false
                    }
                    let moving = String(payload.dropFirst(FavoritesTab.dragPrefix.count))
                    guard model.contains(moving) else { return false }
                    model.move(session, id: moving, before: id)
                    return true
                }
        } else {
            content
        }
    }
}

enum FavoritesTab {
    /// Marks a drag as a favorite row of this app, so text dropped from
    /// elsewhere is not read as an id.
    static let dragPrefix = "freer-favorite:"
    static var title: String { String(localized: "Favorites") }
}

extension View {
    /// Makes a Favorites row draggable onto another to move it there.
    /// Off while a filter hides rows: the result would be ambiguous.
    func favoriteReorder(_ model: FavoritesModel, session: ActiveSession, id: String, enabled: Bool) -> some View {
        modifier(FavoriteReorderModifier(model: model, session: session, id: id, enabled: enabled))
    }
}
