import SwiftUI
import FCCore
import FCDomain
import FCUI

/// The cashes an op spends **for their coin-days**: a 0–5 or good/bad
/// rating, whose weight is exactly the CD it destroys, and a square
/// update, which must destroy more than the last one did.
///
/// Android has the user tick the cashes (`CashActivity` in select mode)
/// rather than type a number, and so does this. A typed weight with
/// 1/10/100/1000 presets assumed every identity's cashes look alike;
/// they don't — one FID's single old coin carries more CD than another's
/// whole wallet — so the picker shows the CD each cash really holds and
/// the total is what the carve destroys.
///
/// Spendable rows come from the cached snapshot, refreshed from the
/// network once when the cache has none.
struct CoinDayCashPicker: View {

    let session: ActiveSession
    @Binding var picked: [Cash]

    @State private var spendable: [Cash] = []
    @State private var bestHeight: Int64 = 0
    @State private var loading = false
    @State private var loadError: String?
    @State private var showPicker = false

    static func key(_ cash: Cash) -> String { "\(cash.birthTxId):\(cash.birthIndex)" }

    /// The coin-days the picked cashes destroy.
    static func totalCd(_ cashes: [Cash]) -> Int64 {
        cashes.reduce(Int64(0)) { $0 + ($1.cd ?? 0) }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if picked.isEmpty {
                Text("No cash chosen yet.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(picked, id: \.self) { cash in
                    row(cash)
                }
                Divider()
                HStack {
                    Text("Total")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Text("\(Self.grouped(Self.totalCd(picked))) CD")
                        .font(.callout.monospacedDigit().bold())
                }
            }
            HStack(spacing: 8) {
                Button {
                    showPicker = true
                } label: {
                    Label("Choose cash…", systemImage: "plus.circle")
                }
                .disabled(loading || spendable.isEmpty)
                if loading { ProgressView().controlSize(.small) }
                if !picked.isEmpty {
                    Button("Clear") { picked = [] }
                        .buttonStyle(.link)
                }
                Spacer(minLength: 0)
            }
            if let loadError {
                CopyableText(loadError, font: .caption, color: .orange)
                    .fixedSize(horizontal: false, vertical: true)
            } else if !loading && spendable.isEmpty {
                Text("This identity has no spendable cash.")
                    .font(.caption)
                    .foregroundStyle(.orange)
            }
        }
        .task { await load() }
        .sheet(isPresented: $showPicker) {
            CashPickerSheet(
                cashes: spendable,
                alreadyPicked: Set(picked.map(Self.key)),
                bestHeight: bestHeight
            ) { chosen in
                picked.append(contentsOf: chosen)
                showPicker = false
            } onCancel: { showPicker = false }
        }
    }

    private func row(_ cash: Cash) -> some View {
        HStack(spacing: 8) {
            Text(Self.coins(cash.value) + " F")
                .font(.callout.monospacedDigit())
            Text("\(cash.birthTxId.elidingMiddle(head: 6, tail: 4)):\(cash.birthIndex)")
                .font(.system(.caption2, design: .monospaced))
                .foregroundStyle(.tertiary)
            Spacer(minLength: 6)
            Text("\(Self.grouped(cash.cd ?? 0)) CD")
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
            Button {
                picked.removeAll { Self.key($0) == Self.key(cash) }
            } label: {
                Image(systemName: "xmark.circle.fill")
            }
            .buttonStyle(.plain)
            .foregroundStyle(.secondary)
            .help(String(localized: "Remove"))
        }
    }

    private func load() async {
        loading = true
        loadError = nil
        defer { loading = false }
        var snapshot = try? session.wallet.cachedSnapshot(forAddress: session.liveFid)
        if snapshot == nil || (snapshot?.cashes.isEmpty ?? true) {
            do {
                snapshot = try await session.wallet.refreshCashes(forFid: session.liveFid)
            } catch {
                loadError = String(localized: "Couldn't read this identity's cash — \(String(describing: error))")
            }
        }
        bestHeight = snapshot?.bestHeight ?? 0
        guard let h160 = try? FchAddress(fid: session.liveFid).hash160 else {
            spendable = []
            return
        }
        // CoinDays at the snapshot's height, the figure the carve itself
        // counts, rather than whatever the row was stored with.
        let height = snapshot?.bestHeight
        spendable = (snapshot?.cashes ?? []).filter {
            !$0.pendingSpend && $0.withinUnconfirmedChainLimit && $0.locksToP2PKH(hash160: h160)
        }.map { $0.withCd(atHeight: height) }
    }

    static func grouped(_ n: Int64) -> String {
        let f = NumberFormatter()
        f.numberStyle = .decimal
        return f.string(from: NSNumber(value: n)) ?? String(n)
    }

    static func coins(_ sats: Int64) -> String {
        let f = NumberFormatter()
        f.numberStyle = .decimal
        f.minimumFractionDigits = 0
        f.maximumFractionDigits = 8
        f.usesGroupingSeparator = false
        return f.string(from: NSNumber(value: Double(sats) / Double(Cash.satoshisPerBch))) ?? "0"
    }
}
