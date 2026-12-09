import SwiftUI
import AppKit
import UniformTypeIdentifiers
import FCDomain
import FCUI

/// A digest field that also takes the file itself — dropped from Finder
/// or chosen — for the code, protocol and app composers.
///
/// **Dropping hashes; publishing uploads.** A dropped file is hashed
/// where it lies and registered by reference
/// (``PublishBody/storeFileLocally(at:name:types:)``), which is all a
/// draft needs and puts nothing on DISK. The composer calls
/// ``PublishBody/ensureOnDisk(did:progress:)`` just before its carve, so
/// the bytes go public when the record does, and a DISK that cannot be
/// reached fails the publish while it is still free.
///
/// The line under the field says which of the three a digest is: bytes
/// on this Mac (uploaded on publish), a file edited since it was hashed
/// (refused on publish), or a digest nothing here holds (carved as typed).
struct DidFileField: View {
    let session: ActiveSession
    @Binding var did: String
    var placeholder: String
    /// Release Sync locks the digest to the release file; a drop must
    /// not quietly disagree with it.
    var locked: Bool = false
    var monospacedFont: Font = .system(.body, design: .monospaced)
    /// Hears every file taken, after its digest is in the field — the
    /// app editor guesses the platform from it.
    var onFile: ((URL) -> Void)? = nil

    @State private var targeted = false
    @State private var hashing: String?
    @State private var state: PublishBody.LocalState = .absent
    @State private var error: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 6) {
                TextField(placeholder, text: $did)
                    .disabled(locked || hashing != nil)
                    .fieldInputStyle()
                    .font(monospacedFont)
                if !locked {
                    Button("Choose File…", action: choose)
                        .disabled(hashing != nil)
                        .fixedSize()
                }
            }
            status
        }
        .onDrop(of: [.fileURL], isTargeted: $targeted) { providers in
            guard !locked, hashing == nil, let provider = providers.first else { return false }
            Task {
                guard let url = try? await provider.loadFileURL() else { return }
                await MainActor.run { take(url) }
            }
            return true
        }
        .overlay {
            if targeted && !locked && hashing == nil {
                RoundedRectangle(cornerRadius: 6)
                    .strokeBorder(Color.accentColor, style: StrokeStyle(lineWidth: 2, dash: [5]))
                    .overlay(alignment: .trailing) {
                        Label("Drop to take its digest", systemImage: "number")
                            .font(.caption)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(.regularMaterial, in: Capsule())
                            .padding(.trailing, 6)
                    }
                    .padding(-3)
                    .allowsHitTesting(false)
            }
        }
        .task(id: did) { await refresh() }
    }

    @ViewBuilder
    private var status: some View {
        if let hashing {
            HStack(spacing: 5) {
                ProgressView().controlSize(.mini)
                Text("Hashing \(hashing)…").font(.caption2).foregroundStyle(.secondary)
            }
        } else if let error {
            CopyableText(error, font: .caption2).foregroundStyle(.red)
        } else {
            switch state {
            case .here(let url):
                CopyableText(
                    String(localized: "\(url.lastPathComponent) is on this Mac. It is uploaded to DISK, unencrypted, when you publish; the file stays where it is."),
                    font: .caption2
                )
                .foregroundStyle(.secondary)
            case .changed(let url, _):
                CopyableText(
                    String(localized: "\(url.lastPathComponent) has changed since it was hashed, so it no longer matches. Drop it again to take its new digest."),
                    font: .caption2
                )
                .foregroundStyle(.orange)
            case .absent:
                if !locked {
                    Text(did.trimmingCharacters(in: .whitespaces).isEmpty
                         ? String(localized: "Drop the file here, or choose it, to fill in its digest.")
                         : String(localized: "Not on this Mac: the chain gets the digest only, and nothing is uploaded."))
                        .font(.caption2)
                        .foregroundStyle(.tertiary)
                }
            }
        }
    }

    private func choose() {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        panel.prompt = String(localized: "Choose")
        guard panel.runModal() == .OK, let url = panel.url else { return }
        take(url)
    }

    private func take(_ url: URL) {
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDir), !isDir.boolValue else {
            error = String(localized: "\(url.lastPathComponent) is a folder. Drop the file itself — an archive of the folder, for instance.")
            return
        }
        error = nil
        hashing = url.lastPathComponent
        let body = session.publishBody
        Task {
            // A build can be hundreds of megabytes: hash off the main thread.
            let result = await Task.detached { () -> Result<String, Error> in
                Result { try body.storeFileLocally(at: url) }
            }.value
            hashing = nil
            switch result {
            case .success(let digest):
                did = digest
                onFile?(url)
                await refresh()
            case .failure(let failure):
                error = String(localized: "Couldn't hash \(url.lastPathComponent): \(String(describing: failure))")
            }
        }
    }

    private func refresh() async {
        let digest = did
        let body = session.publishBody
        state = await Task.detached { body.localState(did: digest) }.value
    }
}
