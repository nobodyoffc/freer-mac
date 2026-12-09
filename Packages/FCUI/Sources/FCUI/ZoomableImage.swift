import SwiftUI

/// A picture that starts fitted to its space and can be pinched (up to
/// 8×), dragged, and double-tapped (double-clicked on a Mac) to zoom in
/// on that spot or back out. A single tap goes to `onTap`. The picture
/// never drifts off: an axis it does not fill stays centred. Android's
/// `ZoomImageView` behaves the same way.
public struct ZoomableImage: View {
    private let image: Image
    private let pixelSize: CGSize
    private let onTap: (() -> Void)?

    private static let maxZoom: CGFloat = 8
    private static let doubleTapZoom: CGFloat = 2.5

    @State private var scale: CGFloat = 1
    @State private var settledScale: CGFloat = 1
    @State private var offset: CGSize = .zero
    @State private var settledOffset: CGSize = .zero

    /// - Parameter pixelSize: the picture's own size, for its aspect ratio.
    public init(_ image: Image, size pixelSize: CGSize, onTap: (() -> Void)? = nil) {
        self.image = image
        self.pixelSize = pixelSize
        self.onTap = onTap
    }

    public var body: some View {
        GeometryReader { geo in
            image
                .resizable()
                .aspectRatio(contentMode: .fit)
                .scaleEffect(scale)
                .offset(offset)
                .frame(width: geo.size.width, height: geo.size.height)
                .contentShape(Rectangle())
                .clipped()
                .gesture(
                    MagnifyGesture()
                        .onChanged { value in
                            scale = clampScale(settledScale * value.magnification)
                            offset = clampOffset(settledOffset, in: geo.size)
                        }
                        .onEnded { _ in settle(in: geo.size) }
                )
                .simultaneousGesture(
                    DragGesture()
                        .onChanged { value in
                            guard scale > 1 else { return }
                            offset = clampOffset(
                                CGSize(width: settledOffset.width + value.translation.width,
                                       height: settledOffset.height + value.translation.height),
                                in: geo.size)
                        }
                        .onEnded { _ in settle(in: geo.size) }
                )
                .onTapGesture(count: 2, coordinateSpace: .local) { location in
                    withAnimation(.easeOut(duration: 0.2)) {
                        if scale > 1.05 {
                            scale = 1
                            offset = .zero
                        } else {
                            // Keep the tapped spot under the finger.
                            let s = Self.doubleTapZoom
                            let dx = location.x - geo.size.width / 2
                            let dy = location.y - geo.size.height / 2
                            scale = s
                            offset = clampOffset(CGSize(width: dx * (1 - s), height: dy * (1 - s)), in: geo.size)
                        }
                    }
                    settledScale = scale
                    settledOffset = offset
                }
                .onTapGesture { onTap?() }
                .onChange(of: geo.size) {
                    scale = 1
                    settledScale = 1
                    offset = .zero
                    settledOffset = .zero
                }
        }
    }

    private func clampScale(_ s: CGFloat) -> CGFloat {
        min(Self.maxZoom, max(1, s))
    }

    private func settle(in space: CGSize) {
        settledScale = scale
        offset = clampOffset(offset, in: space)
        settledOffset = offset
    }

    /// How far the zoomed picture may move before an edge comes inside the view.
    private func clampOffset(_ proposed: CGSize, in space: CGSize) -> CGSize {
        guard pixelSize.width > 0, pixelSize.height > 0, space.width > 0, space.height > 0 else { return .zero }
        let fit = min(space.width / pixelSize.width, space.height / pixelSize.height)
        let shownWidth = pixelSize.width * fit * scale
        let shownHeight = pixelSize.height * fit * scale
        let maxX = max(0, (shownWidth - space.width) / 2)
        let maxY = max(0, (shownHeight - space.height) / 2)
        return CGSize(width: min(maxX, max(-maxX, proposed.width)),
                      height: min(maxY, max(-maxY, proposed.height)))
    }
}
