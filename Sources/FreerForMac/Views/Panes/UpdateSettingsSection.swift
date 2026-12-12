import SwiftUI
import AppKit
import FCDomain
import FCUI

/// Settings → Updates. Freer for Mac's own App record on the chain is read
/// by its AID, which only its owner can update, so no publisher check is
/// needed. Its `ver` is compared with this build; a newer macOS entry in
/// `downloads` is fetched by its did (hash-checked), saved to Downloads and
/// opened, so the user drags the new Freer into Applications. Gatekeeper
/// checks the signature and notarization when it first runs.
///
/// Only on a click: an automatic check would tell the server, again and
/// again, that this Mac runs Freer. The Android twin is `AppUpdate.java`.
struct UpdateSettingsSection: View {
    let session: ActiveSession
    @Environment(AppState.self) private var appState

    /// The download is the transfer center's, so it goes on, and shows,
    /// while Settings is not on screen.
    private static let downloadKey = "settings.update"
    private var running: TransferCenter.Transfer? { appState.transfers.transfer(Self.downloadKey) }

    /// Freer for Mac's App record on the chain.
    static let freerMacAid = "3a86f3d230aec146c7f758ec11651a00cfda22e572b8f23432c7902ce7149587"
    /// Where to send the user when the record has no link to offer.
    static let releasesPage = URL(string: "https://github.com/nobodyoffc/freer-mac/releases/latest")!

    private enum Status: Equatable {
        case idle
        case checking
        case upToDate(String)
        case available(ver: String, download: AppRecord.Download?)
        case downloading
        case opened(String)
        case failed(String)
    }

    @State private var status: Status = .idle
    @State private var record: AppRecord?
    /// Whether this section is on screen: a download that ends after the
    /// user left Settings reports in the window's notices instead.
    @State private var presence = PanePresence()

    private static var currentVersion: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0"
    }

    var body: some View {
        Section("Updates") {
            HStack(spacing: 12) {
                Text("Freer for Mac \(Self.currentVersion)")
                Spacer()
                if status == .checking {
                    ProgressView().controlSize(.small)
                }
                Button("Check for Updates") { Task { await check() } }
                    .disabled(status == .checking || running != nil)
            }
            if let running {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Downloading \(running.name)…")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                    TransferProgressLine(progress: running.progress)
                }
            } else {
                statusRow
            }
        }
        .tracksPresence(presence)
    }

    @ViewBuilder
    private var statusRow: some View {
        switch status {
        case .idle, .checking:
            EmptyView()
        case .upToDate(let ver):
            Label("You have the latest version (\(ver)).", systemImage: "checkmark.circle.fill")
                .foregroundStyle(.green)
                .font(.callout)
        case .available(let ver, let download):
            HStack(spacing: 12) {
                Text("Version \(ver) is out.")
                    .font(.callout)
                Spacer()
                if let download, Self.validDid(download.did) {
                    Button("Download and Open") { Task { await fetch(download) } }
                        .buttonStyle(.borderedProminent)
                }
                Button("Download It Myself") { openManual(download) }
            }
        case .downloading:
            Text("Downloading…")
                .font(.callout)
                .foregroundStyle(.secondary)
        case .opened(let name):
            VStack(alignment: .leading, spacing: 6) {
                Text("\(name) is in Downloads and open in Finder. Quit Freer, then drag Freer from that window into Applications and replace the old one.")
                    .font(.callout)
                    .fixedSize(horizontal: false, vertical: true)
                Button("Quit Freer") { NSApp.terminate(nil) }
            }
        case .failed(let message):
            VStack(alignment: .leading, spacing: 6) {
                CopyableText(message, font: .callout)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
                Button("Download It Myself") { openManual(currentDownload) }
            }
        }
    }

    private var currentDownload: AppRecord.Download? {
        record.flatMap(Self.macDownload)
    }

    // MARK: - check

    @MainActor
    private func check() async {
        status = .checking
        do {
            let found = try await session.appService.fetchAppsByIds([Self.freerMacAid])
            guard let app = found[Self.freerMacAid],
                  let ver = app.ver?.trimmingCharacters(in: .whitespacesAndNewlines), !ver.isEmpty
            else {
                status = .failed(String(localized: "Could not read Freer's record on the chain. Check the network and try again."))
                return
            }
            record = app
            if Self.compareVersions(ver, Self.currentVersion) > 0 {
                status = .available(ver: ver, download: Self.macDownload(app))
            } else {
                status = .upToDate(Self.currentVersion)
            }
        } catch {
            status = .failed(String(localized: "Could not read Freer's record on the chain: \(String(describing: error))"))
        }
    }

    /// The record's macOS entry: os "macos"/"mac", else the first .dmg link.
    static func macDownload(_ app: AppRecord) -> AppRecord.Download? {
        let downloads = app.downloads ?? []
        if let d = downloads.first(where: {
            let os = $0.os?.trimmingCharacters(in: .whitespaces).lowercased()
            return os == "macos" || os == "mac" || os == "osx"
        }) { return d }
        return downloads.first { $0.link?.lowercased().hasSuffix(".dmg") == true }
    }

    // MARK: - fetch

    @MainActor
    private func fetch(_ d: AppRecord.Download) async {
        guard let did = d.did?.lowercased(), Self.validDid(did) else { return }
        let link = Self.webLink(d.link)
        let name = link.map(\.lastPathComponent).flatMap { $0.hasSuffix(".dmg") ? $0 : nil }
            ?? "Freer-\(record?.ver ?? "update").dmg"
        let now = Hat.currentTimeMillis()
        let work = Hat(born: now, last: now, name: name, desc: "App \(Self.freerMacAid)",
                       types: ["application/octet-stream"], state: .active, id: did)
        let route = appState.outcomeRoute(presence, pane: .settings)
        status = .downloading
        let body = session.publishBody
        do {
            let fetched = try await appState.transfers.run(Self.downloadKey, name: name, direction: .download) { reporter in
                try await body.fetchListed(
                    did: did, link: link, work: work,
                    onTotal: { reporter.begin(total: $0) }, progress: reporter.received
                )
            }
            let downloads = try FileManager.default.url(
                for: .downloadsDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
            let target = downloads.appendingPathComponent(name)
            try? FileManager.default.removeItem(at: target)
            try FileManager.default.copyItem(at: fetched, to: target)
            // Opening a DMG mounts it and shows its window in Finder.
            NSWorkspace.shared.open(target)
            route.deliver(String(localized: "\(name) is in Downloads and open in Finder. Quit Freer, then drag Freer from that window into Applications and replace the old one.")) {
                status = .opened(name)
            }
        } catch {
            let message = String(localized: "Download failed: \(String(describing: error))")
            route.deliver(message, failure: true) { status = .failed(message) }
        }
    }

    /// The record's own web link, else the latest release page.
    private func openManual(_ d: AppRecord.Download?) {
        NSWorkspace.shared.open(Self.webLink(d?.link) ?? Self.releasesPage)
    }

    // MARK: - helpers

    private static func webLink(_ link: String?) -> URL? {
        guard let text = link?.trimmingCharacters(in: .whitespacesAndNewlines),
              let url = URL(string: text),
              let scheme = url.scheme?.lowercased(), scheme == "https" || scheme == "http"
        else { return nil }
        return url
    }

    private static func validDid(_ did: String?) -> Bool {
        guard let did, did.count == 64 else { return false }
        return did.allSatisfy(\.isHexDigit)
    }

    /// Compares dotted versions numerically ("0.10" > "0.9"); a leading "v" is ignored.
    static func compareVersions(_ a: String, _ b: String) -> Int {
        func parts(_ v: String) -> [Int] {
            var s = v.trimmingCharacters(in: .whitespaces)
            if s.lowercased().hasPrefix("v") { s.removeFirst() }
            return s.split(whereSeparator: { $0 == "." || $0 == "-" })
                .map { Int($0.prefix(while: \.isNumber).prefix(9)) ?? 0 }
        }
        let x = parts(a), y = parts(b)
        for i in 0..<max(x.count, y.count) {
            let p = i < x.count ? x[i] : 0
            let q = i < y.count ? y[i] : 0
            if p != q { return p < q ? -1 : 1 }
        }
        return 0
    }
}
