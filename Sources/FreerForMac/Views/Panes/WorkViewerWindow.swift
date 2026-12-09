import SwiftUI
import AppKit
import AVFoundation
import FCDomain
import FCUI

/// What a viewer window shows: a work's own file, or a work's cover.
enum ViewedWork {
    case media(MediaKind, MediaRecord)
    case text(TextRecord)
    /// The FEIP24 Image a work's `cover` names (its id, not a DID).
    case cover(String)

    var title: String {
        switch self {
        case .media(_, let r):
            return r.title?.isEmpty == false ? r.title! : String(localized: "Untitled")
        case .text(let r):
            return r.title?.isEmpty == false ? r.title! : String(localized: "Untitled")
        case .cover:
            return String(localized: "Cover")
        }
    }
}

/// A work's content in a window of its own, so the list stays usable
/// while it downloads or plays. Opening one is the request to download:
/// a row's thumbnail and the reader's open buttons lead here, and
/// nothing else fetches these bytes unasked.
@MainActor
enum WorkViewerWindow {
    private static var open: [NSWindow] = []

    /// - Parameter onFetched: called once the file is on this Mac, so a
    ///   reader showing only local bytes can show it too.
    static func show(session: ActiveSession, _ work: ViewedWork, onFetched: (() -> Void)? = nil) {
        let view = WorkViewerView(session: session, work: work, onFetched: onFetched)
            .controlSize(.large)
            .frame(minWidth: 480, minHeight: 360)
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 820, height: 640),
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        window.title = work.title
        window.isReleasedWhenClosed = false
        window.collectionBehavior.insert(.fullScreenPrimary)
        window.contentViewController = NSHostingController(rootView: view)
        window.setContentSize(NSSize(width: 820, height: 640))
        window.center()
        open.append(window)
        var token: NSObjectProtocol?
        token = NotificationCenter.default.addObserver(
            forName: NSWindow.willCloseNotification, object: window, queue: .main
        ) { _ in
            MainActor.assumeIsolated {
                // Dropping the view stops a playing video or sound.
                window.contentViewController = nil
                open.removeAll { $0 === window }
                if let token { NotificationCenter.default.removeObserver(token) }
            }
        }
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }
}

/// Fetches a work (this Mac, then our DISK, the record's DISKs, the
/// publisher's), showing the download's progress, and then shows it: a
/// picture, a playing video, a sound, a document. A picture can be
/// zoomed, and its ⛶ button puts the window in full screen without the
/// button row; a video has the player's own full-screen button.
struct WorkViewerView: View {
    let session: ActiveSession
    let work: ViewedWork
    var onFetched: (() -> Void)?

    @State private var url: URL?
    @State private var picture: NSImage?
    @State private var player: AVPlayer?
    @State private var loading = true
    @State private var failure: String?
    @State private var transfer: TransferProgress?
    /// For a cover: the Image it resolved to.
    @State private var coverRecord: MediaRecord?
    @State private var window: NSWindow?
    @State private var fullScreen = false

    var body: some View {
        VStack(spacing: 0) {
            content
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            if !fullScreen {
                Divider()
                buttonRow
            }
        }
        .background(HostWindowReader { window = $0 })
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didEnterFullScreenNotification)) {
            if ($0.object as? NSWindow) === window { fullScreen = true }
        }
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didExitFullScreenNotification)) {
            if ($0.object as? NSWindow) === window { fullScreen = false }
        }
        .task { await load() }
    }

    private var buttonRow: some View {
            HStack {
                if url != nil {
                    Button("Open") { if let url { _ = FileOpening.open(url, named: suggestedName) } }
                    Button("Save a copy…") { saveCopy() }
                }
                Spacer()
                Button("Close") { (window ?? NSApp.keyWindow)?.performClose(nil) }
                    .keyboardShortcut(.cancelAction)
            }
            .padding(12)
    }

    @ViewBuilder
    private var content: some View {
        if loading {
            VStack(spacing: 10) {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("Fetching…").foregroundStyle(.secondary)
                }
                if let transfer {
                    TransferProgressLine(progress: transfer).frame(maxWidth: 420)
                }
            }
            .padding(24)
        } else if let failure {
            VStack(spacing: 10) {
                CopyableLabel(String(localized: "Could not be fetched"), systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.orange)
                CopyableText(failure, font: .caption).foregroundStyle(.secondary)
                Button("Try again") { Task { await load() } }
            }
            .padding(24)
            .frame(maxWidth: 520)
        } else if let url {
            switch shownKind {
            case .picture:
                if let picture {
                    ZoomableImage(Image(nsImage: picture), size: picture.size)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                        .background(Color.black)
                        .overlay(alignment: .topTrailing) { fullScreenButton }
                } else {
                    undecodable
                }
            case .video:
                VideoPlayerView(player: player ?? Self.videoPlayer(url, format: format))
                    .background(Color.black)
            case .sound:
                AudioPlaybackView(url: url, format: format)
                    .padding(24)
                    .frame(maxWidth: 520)
            case .document:
                ScrollView {
                    PublishDocumentView(url: url, format: format, title: documentTitle)
                        .padding(20)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
        }
    }

    private var fullScreenButton: some View {
        Button { window?.toggleFullScreen(nil) } label: {
            Image(systemName: fullScreen
                  ? "arrow.down.right.and.arrow.up.left"
                  : "arrow.up.left.and.arrow.down.right")
                .font(.system(size: 14, weight: .semibold))
                .foregroundStyle(.white)
                .frame(width: 32, height: 32)
                .background(Circle().fill(Color.black.opacity(0.4)))
        }
        .buttonStyle(.plain)
        .help(fullScreen ? String(localized: "Exit full screen") : String(localized: "Full screen"))
        .padding(12)
    }

    private var undecodable: some View {
        VStack(spacing: 6) {
            CopyableLabel(String(localized: "Fetched, but not something macOS can show"), systemImage: "questionmark.square")
                .foregroundStyle(.orange)
            Text("The bytes hash to the carved document ID, so this is the right file. Open it to hand it to another app.")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .padding(24)
    }

    private enum Shown { case picture, video, sound, document }

    private var shownKind: Shown {
        switch work {
        case .media(.image, _), .cover: return .picture
        case .media(.video, _): return .video
        case .media(.sound, _): return .sound
        case .text: return .document
        }
    }

    private var format: String? {
        switch work {
        case .media(_, let r): return r.format
        case .text(let r): return r.format
        case .cover: return coverRecord?.format
        }
    }

    private var documentTitle: String {
        if case .text(let r) = work { return r.name }
        return work.title
    }

    private var suggestedName: String {
        if case .text(let r) = work { return r.name }
        let fallback: String
        switch shownKind {
        case .picture: fallback = "png"
        case .sound: fallback = "m4a"
        case .video: fallback = "mp4"
        case .document: fallback = "txt"
        }
        let ext = (url?.pathExtension).flatMap { $0.isEmpty ? nil : $0 } ?? fallback
        return "\(work.title).\(ext)"
    }

    private func load() async {
        loading = true
        failure = nil
        transfer = nil
        let body = session.publishBody
        let did: String
        let publisher: String?
        let locas: [String]?
        let hat: Hat?
        switch work {
        case .media(_, let r):
            guard let d = r.did, !d.isEmpty else { return fail(String(localized: "This record has no file.")) }
            (did, publisher, locas, hat) = (d, r.publisher, r.locas, try? Hat.fromMedia(r))
        case .text(let r):
            guard let d = r.did, !d.isEmpty else { return fail(String(localized: "This record has no body.")) }
            (did, publisher, locas, hat) = (d, r.publisher, r.locas, try? Hat.fromText(r))
        case .cover(let id):
            guard let r = await CoverRecords.shared.record(id, session: session),
                  let d = r.did, d.count == 64 else {
                return fail(String(localized: "The cover \(id.elidingMiddle(head: 8, tail: 6)) is not an image on chain."))
            }
            guard !r.isDeleted else { return fail(String(localized: "The cover image was deleted by its publisher.")) }
            coverRecord = r
            (did, publisher, locas, hat) = (d, r.publisher, r.locas, try? Hat.fromMedia(r))
        }
        let meter = TransferMeter { received, total in
            var t = transfer ?? TransferProgress()
            if let total {
                t.restart(total: total)
            } else if let received {
                t.advance(to: received)
            }
            transfer = t
        }
        fetchCover()
        do {
            let wasLocal = body.isLocal(did: did)
            // The line shows from the start, the size as soon as our DISK
            // says it — not only once the first bytes arrive.
            if !wasLocal {
                transfer = TransferProgress()
                if let size = await body.diskSize(did: did) { meter.onTotal(size) }
            }
            let fetched = try await body.fetchURL(
                did: did, publisher: publisher, locas: locas, work: hat, progress: meter.progress
            )
            let decoded: NSImage? = shownKind == .picture
                ? await Task.detached { NSImage(contentsOf: fetched) }.value
                : nil
            url = fetched
            picture = decoded
            if shownKind == .video {
                let p = Self.videoPlayer(fetched, format: format)
                player = p
                p.play()
            }
            transfer = nil
            loading = false
            if !wasLocal {
                // Rows on screen showing this work, or this cover, draw
                // it now rather than on their next reload.
                CoverRecords.shared.kept.insert(did)
                onFetched?()
            }
        } catch {
            fail(String(describing: error))
        }
    }

    /// Playing a Video (or reading a Text) fetches its cover too, so the
    /// list's row shows the cover from then on: the sign that the work is
    /// on this device. Runs beside the work's own download; rows already
    /// on screen pick it up through `CoverRecords.kept`.
    private func fetchCover() {
        let cover: String?
        switch work {
        case .media(.video, let r), .media(.sound, let r): cover = r.cover
        case .text(let r): cover = r.cover
        default: cover = nil
        }
        guard let cover, !cover.isEmpty else { return }
        let session = session
        Task {
            guard let r = await CoverRecords.shared.record(cover, session: session),
                  !r.isDeleted, let did = r.did, did.count == 64 else { return }
            let body = session.publishBody
            if !body.isLocal(did: did) {
                guard (try? await body.fetchURL(
                    did: did, publisher: r.publisher, locas: r.locas, work: try? Hat.fromMedia(r)
                )) != nil else { return }
            }
            CoverRecords.shared.kept.insert(did)
        }
    }

    private static func videoPlayer(_ url: URL, format: String?) -> AVPlayer {
        AVPlayer(playerItem: AVPlayerItem(asset: mediaAsset(url, format: format, fallback: "video/mp4")))
    }

    private func fail(_ why: String) {
        failure = why
        transfer = nil
        loading = false
    }

    private func saveCopy() {
        guard let source = url else { return }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = suggestedName
        guard panel.runModal() == .OK, let target = panel.url else { return }
        try? FileManager.default.removeItem(at: target)
        try? FileManager.default.copyItem(at: source, to: target)
    }
}

/// The icon behind a reader's Document or Cover ID: the one way a
/// reader shows its work, in a viewer window that downloads it if need be.
struct WorkOpenButton: View {
    let systemImage: String
    let action: () -> Void

    var body: some View {
        Button(action: action) { Image(systemName: systemImage) }
            .buttonStyle(.borderless)
            .controlSize(.regular)
            .help(String(localized: "Open in its own window, downloading it if need be"))
    }
}

/// Hands back the window a SwiftUI view sits in, once it has one.
private struct HostWindowReader: NSViewRepresentable {
    let found: (NSWindow?) -> Void

    func makeNSView(context: Context) -> NSView {
        let view = NSView()
        DispatchQueue.main.async { found(view.window) }
        return view
    }

    func updateNSView(_ view: NSView, context: Context) {}
}
