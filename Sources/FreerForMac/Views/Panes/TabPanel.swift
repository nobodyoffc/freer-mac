import SwiftUI

/// The tab panel Android and iOS put round a list (Android's
/// `record_panel`), laid out the Mac's way: the tabs stay at the top,
/// in a row with the pane's search, sort and buttons, and what the
/// selected tab shows — status, banner, rows — sits in a quiet panel
/// under them. The selected tab is filled in the panel's colour with
/// rounded top corners, so it rises out of the panel. Switching moves
/// that join at once: no slide, no press highlight.
///
///     TabPanel {
///         PanelTabs(selection: $tab, values: Tab.allCases) { Text($0.rawValue) }
///     } controls: {
///         toolbar
///     } content: {
///         list
///     }
struct TabPanel<Tabs: View, Controls: View, Content: View>: View {
    @ViewBuilder let tabs: Tabs
    @ViewBuilder let controls: Controls
    @ViewBuilder let content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .bottom, spacing: 12) {
                tabs
                Spacer(minLength: 8)
                controls
                    .padding(.bottom, 6)
            }
            VStack(alignment: .leading, spacing: 16) {
                content
            }
            .padding(12)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            .background(
                UnevenRoundedRectangle(bottomLeadingRadius: TabPanelStyle.radius,
                                       bottomTrailingRadius: TabPanelStyle.radius,
                                       topTrailingRadius: TabPanelStyle.radius,
                                       style: .continuous)
                    .fill(TabPanelStyle.fill)
            )
        }
    }
}

extension TabPanel where Controls == EmptyView {
    /// Tabs with nothing beside them (TX).
    init(@ViewBuilder tabs: () -> Tabs, @ViewBuilder content: () -> Content) {
        self.tabs = tabs()
        self.controls = EmptyView()
        self.content = content()
    }
}

enum TabPanelStyle {
    static let radius: CGFloat = 10
    /// Quiet on purpose: a step off the window, in light and dark.
    static var fill: Color { Color(nsColor: .controlBackgroundColor) }
}

/// The tab row of a ``TabPanel``. The selected tab is bold, in the
/// accent colour, and filled in the panel's colour; the others are plain
/// and grey.
struct PanelTabs<Value: Hashable>: View {
    @Binding var selection: Value
    let values: [Value]
    let title: (Value) -> Text

    init<C: Collection>(selection: Binding<Value>, values: C, title: @escaping (Value) -> Text) where C.Element == Value {
        self._selection = selection
        self.values = Array(values)
        self.title = title
    }

    var body: some View {
        HStack(spacing: 0) {
            ForEach(values, id: \.self) { value in
                let chosen = value == selection
                Button {
                    selection = value
                } label: {
                    title(value)
                        .fontWeight(chosen ? .semibold : .regular)
                        .lineLimit(1)
                        .fixedSize()
                        .foregroundStyle(chosen ? Color.accentColor : Color.secondary)
                        .padding(.horizontal, 14)
                        .frame(height: 30)
                        .background {
                            if chosen {
                                UnevenRoundedRectangle(topLeadingRadius: TabPanelStyle.radius,
                                                       topTrailingRadius: TabPanelStyle.radius,
                                                       style: .continuous)
                                    .fill(TabPanelStyle.fill)
                            }
                        }
                        .contentShape(Rectangle())
                }
                .buttonStyle(StillButtonStyle())
                .accessibilityAddTraits(chosen ? .isSelected : [])
            }
        }
        .fixedSize()
        .transaction { $0.animation = nil }
    }
}

/// A button that does not dim or highlight while pressed.
private struct StillButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View { configuration.label }
}
