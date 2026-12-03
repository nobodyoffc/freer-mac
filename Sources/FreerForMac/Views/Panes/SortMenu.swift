import SwiftUI

/// A list's sort: the field and the direction, on every tab. On a chain
/// tab the index sorts — browsing as well as searching; on a tab kept on
/// this device (Favorites, Following, Drafts, Hidden) the loaded rows are
/// sorted here with ``LocalSort``. The first choice is the tab's own
/// order: height on the chain, your order in Favorites, unread first in
/// Following.
struct SortMenu<F: Hashable>: View {
    @Binding var field: F?
    @Binding var ascending: Bool
    let fields: [F]
    let label: (F) -> String
    let defaultLabel: String
    /// False on a local tab left in its own order, which has no direction.
    var orderApplies = true

    var body: some View {
        Menu {
            Picker("Sort by", selection: $field) {
                Text(defaultLabel).tag(F?.none)
                ForEach(fields, id: \.self) { Text(label($0)).tag(F?.some($0)) }
            }
            Picker("Order", selection: $ascending) {
                Text("Newest / Z→A first").tag(false)
                Text("Oldest / A→Z first").tag(true)
            }
            .disabled(!orderApplies)
        } label: {
            Label(field.map(label) ?? String(localized: "Sort"), systemImage: "arrow.up.arrow.down")
        }
        .menuStyle(.borderlessButton)
        .fixedSize()
        .help("Sort this list — on the chain tabs the index sorts it, on the others the rows kept here are sorted")
    }
}
