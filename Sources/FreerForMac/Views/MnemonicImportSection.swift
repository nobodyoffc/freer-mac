import SwiftUI
import FCCore
import FCUI

/// Ports keys from another wallet's BIP39 mnemonic — the Mnemonic source of
/// ``AddMainView``, after Android's `ImportMnemonicActivity`.
///
/// The user picks the path their old wallet used, pages through the derived
/// addresses shown the way that wallet showed them (FID, BTC, ETH, DOGE, LTC
/// or TRX), and ticks the ones to keep; each becomes a main FID. Only the
/// ticked private keys are saved, never the phrase.
///
/// Nothing is asked of the network: looking up balances would tell a server
/// which FIDs belong together.
///
/// The same file is in Freer for iOS (`Freer/Views`); it uses no AppKit or
/// UIKit so the two copies stay identical.
@MainActor @Observable
final class MnemonicImport {

    struct Preset: Identifiable {
        let id: Int
        let name: String
        /// A path whose `i` level is the address index; nil is Custom.
        let template: String?
        var title: String { template.map { "\(name)  \($0)" } ?? name }
    }

    static let presets: [Preset] = [
        Preset(id: 0, name: String(localized: "Bitcoin"), template: "m/44'/0'/0'/0/i"),
        Preset(id: 1, name: String(localized: "Bitcoin SegWit 3…"), template: "m/49'/0'/0'/0/i"),
        Preset(id: 2, name: String(localized: "Bitcoin SegWit bc1…"), template: "m/84'/0'/0'/0/i"),
        Preset(id: 3, name: String(localized: "Bitcoin Cash"), template: "m/44'/145'/0'/0/i"),
        Preset(id: 4, name: String(localized: "Ethereum"), template: "m/44'/60'/0'/0/i"),
        Preset(id: 5, name: String(localized: "Dogecoin"), template: "m/44'/3'/0'/0/i"),
        Preset(id: 6, name: String(localized: "Litecoin"), template: "m/44'/2'/0'/0/i"),
        Preset(id: 7, name: String(localized: "TRON"), template: "m/44'/195'/0'/0/i"),
        Preset(id: 8, name: String(localized: "Custom path"), template: nil),
    ]

    /// How a derived key is shown: as the address the user's old wallet showed.
    enum Coin: String, CaseIterable, Identifiable {
        case fid = "FID", btc = "BTC", eth = "ETH", doge = "DOGE", ltc = "LTC", trx = "TRX"
        var id: String { rawValue }

        nonisolated func address(pubkey33: Data, path: [UInt32]) throws -> String {
            switch self {
            case .fid:
                return try FchAddress(publicKey: pubkey33).fid
            case .btc:
                // The address type follows the path's purpose level.
                switch path.first ?? 0 {
                case 84 | Bip32.hardened: return try ChainAddresses.btcP2wpkh(pubkey33: pubkey33)
                case 49 | Bip32.hardened: return ChainAddresses.btcP2shP2wpkh(pubkey33: pubkey33)
                default: return ChainAddresses.btcP2pkh(pubkey33: pubkey33)
                }
            case .eth: return try ChainAddresses.eth(pubkey33: pubkey33)
            case .doge: return ChainAddresses.doge(pubkey33: pubkey33)
            case .ltc: return ChainAddresses.ltc(pubkey33: pubkey33)
            case .trx: return try ChainAddresses.trx(pubkey33: pubkey33)
            }
        }
    }

    struct Row: Identifiable, Sendable {
        let path: String
        let address: String
        var id: String { path }
    }

    enum Status: Equatable {
        case empty
        case valid(words: Int)
        case invalid(String)
    }

    struct Key: Sendable {
        let prikey: Data
        let fid: String
        let path: String
    }

    static let pageSize: UInt32 = 10
    /// The last page still keeps every index below 2^31.
    static let maxStart: UInt32 = Bip32.hardened - pageSize

    var phrase = ""
    var passphrase = ""
    var presetID = 0
    var customTemplate = "m/44'/0'/0'/0/i"
    var coin: Coin = .fid
    private(set) var start: UInt32 = 0
    /// Ticked addresses by full path, in the order ticked. They outlive a
    /// page or path change, not a phrase change.
    private(set) var picks: [String] = []
    private(set) var rows: [Row] = []
    private(set) var status: Status = .empty
    private(set) var pathError: String?

    /// Drops a page that arrives after the inputs changed again.
    private var generation = 0
    private var refreshTask: Task<Void, Never>?

    var preset: Preset { Self.presets.first { $0.id == presetID } ?? Self.presets[0] }
    var template: String { preset.template ?? customTemplate }
    var canImport: Bool {
        if case .valid = status { return !picks.isEmpty }
        return false
    }

    func isPicked(_ row: Row) -> Bool { picks.contains(row.path) }

    func toggle(_ row: Row) {
        if let i = picks.firstIndex(of: row.path) { picks.remove(at: i) } else { picks.append(row.path) }
    }

    /// Another phrase or passphrase makes every path a different key: start over.
    func keyChanged() {
        picks = []
        start = 0
        refresh(debounce: true)
    }

    func pathChanged() {
        start = 0
        refresh()
    }

    func go(to index: UInt32) {
        let clamped = min(index, Self.maxStart)
        guard clamped != start else { return }
        start = clamped
        refresh()
    }

    func previousPage() { go(to: start - min(start, Self.pageSize)) }
    func nextPage() { go(to: start + Self.pageSize) }

    func clear() {
        refreshTask?.cancel()
        generation += 1
        phrase = ""
        passphrase = ""
        picks = []
        rows = []
        start = 0
        status = .empty
        pathError = nil
    }

    func refresh(debounce: Bool = false) {
        refreshTask?.cancel()
        generation += 1
        let gen = generation
        pathError = nil

        let phrase = Bip39.normalize(self.phrase)
        status = Self.check(phrase)
        guard case .valid = status else {
            rows = []
            return
        }
        let paths: [[UInt32]]
        do {
            paths = try (0 ..< Self.pageSize).map { try Bip32.path(template: template, index: start + $0) }
        } catch {
            pathError = String(describing: error)
            rows = []
            return
        }
        // A passphrase's spaces count in BIP39, so it is not trimmed.
        let passphrase = self.passphrase
        let coin = self.coin
        refreshTask = Task { [weak self] in
            if debounce {
                try? await Task.sleep(for: .milliseconds(300))
                if Task.isCancelled { return }
            }
            let result = await Task.detached(priority: .userInitiated) { () -> Result<[Row], Error> in
                Result {
                    let seed = try Bip39.seed(mnemonic: phrase, passphrase: passphrase)
                    return try paths.map { path in
                        let pubkey = try Secp256k1.publicKey(fromPrivateKey: Bip32.privateKey(seed: seed, path: path))
                        return Row(path: Bip32.format(path), address: try coin.address(pubkey33: pubkey, path: path))
                    }
                }
            }.value
            guard let self, gen == self.generation else { return }
            switch result {
            case .success(let rows): self.rows = rows
            case .failure(let error):
                self.rows = []
                self.pathError = String(describing: error)
            }
        }
    }

    /// The private keys of the ticked addresses, derived off the main actor.
    func deriveTicked() async throws -> [Key] {
        let phrase = Bip39.normalize(self.phrase)
        try Bip39.entropy(fromMnemonic: phrase)
        let passphrase = self.passphrase
        let picks = self.picks
        return try await Task.detached(priority: .userInitiated) {
            let seed = try Bip39.seed(mnemonic: phrase, passphrase: passphrase)
            return try picks.map { path in
                let prikey = try Bip32.privateKey(seed: seed, path: Bip32.parsePath(path))
                let fid = try FchAddress(publicKey: Secp256k1.publicKey(fromPrivateKey: prikey)).fid
                return Key(prikey: prikey, fid: fid, path: path)
            }
        }.value
    }

    /// The label a key is saved under: its path when no label was given, and
    /// the path after the label when several keys share one.
    static func label(base: String, path: String, count: Int) -> String {
        let base = base.trimmingCharacters(in: .whitespacesAndNewlines)
        if base.isEmpty { return path }
        return count == 1 ? base : "\(base) \(path)"
    }

    private static func check(_ phrase: String) -> Status {
        guard !phrase.isEmpty else { return .empty }
        do {
            try Bip39.entropy(fromMnemonic: phrase)
            return .valid(words: phrase.split(separator: " ").count)
        } catch Bip39.Failure.unknownWord(let word) {
            return .invalid(String(localized: "Not a BIP39 word: \(word)"))
        } catch Bip39.Failure.wordCount(let count) {
            return .invalid(String(localized: "\(count) words; a phrase has 12, 15, 18, 21 or 24"))
        } catch Bip39.Failure.checksum {
            return .invalid(String(localized: "Checksum fails: a word is wrong or out of order"))
        } catch {
            return .invalid(String(describing: error))
        }
    }
}

struct MnemonicImportSection: View {
    @Bindable var model: MnemonicImport
    let disabled: Bool
    @State private var jumpTo: Int?

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            // Shown in the clear, like the passphrase source: one wrong word
            // and the checksum fails, so the user has to see what they typed.
            TextField("Mnemonic phrase of 12–24 words", text: $model.phrase, axis: .vertical)
                .font(.system(.body, design: .monospaced))
                .lineLimit(2 ... 5)
                .autocorrectionDisabled()
                .plainWordEntry()

            statusLine

            SecureField("BIP39 passphrase (optional)", text: $model.passphrase)

            Picker("Derivation path", selection: $model.presetID) {
                ForEach(MnemonicImport.presets) { preset in
                    Text(verbatim: preset.title).tag(preset.id)
                }
            }
            .pickerStyle(.menu)

            if model.preset.template == nil {
                TextField("Path; i is the address index, e.g. m/44'/60'/i'/0/0", text: $model.customTemplate)
                    .font(.system(.body, design: .monospaced))
                    .autocorrectionDisabled()
                    .plainWordEntry()
            }
            if let pathError = model.pathError {
                CopyableText(pathError).font(.caption).foregroundStyle(.red)
            }

            Picker("Show as", selection: $model.coin) {
                ForEach(MnemonicImport.Coin.allCases) { coin in
                    Text(verbatim: coin.rawValue).tag(coin)
                }
            }
            .pickerStyle(.menu)

            if !model.rows.isEmpty {
                addressList
                pager
            }

            Text("Freer saves only the private keys of the addresses you tick, not the phrase. Keep your phrase as the backup. Tap an address to copy it.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .disabled(disabled)
        .onChange(of: model.phrase) { _, _ in model.keyChanged() }
        .onChange(of: model.passphrase) { _, _ in model.keyChanged() }
        .onChange(of: model.presetID) { _, _ in model.pathChanged() }
        .onChange(of: model.customTemplate) { _, _ in model.refresh(debounce: true) }
        .onChange(of: model.coin) { _, _ in model.refresh() }
        .onAppear { model.refresh() }
    }

    @ViewBuilder
    private var statusLine: some View {
        switch model.status {
        case .empty:
            EmptyView()
        case .valid(let words):
            Label {
                Text("Valid \(words)-word phrase. Tick the addresses to import.")
            } icon: {
                Image(systemName: "checkmark.seal")
            }
            .font(.caption)
            .foregroundStyle(.green)
        case .invalid(let why):
            Label {
                Text(verbatim: why)
            } icon: {
                Image(systemName: "exclamationmark.triangle")
            }
            .font(.caption)
            .foregroundStyle(.red)
        }
    }

    private var addressList: some View {
        VStack(alignment: .leading, spacing: 4) {
            ForEach(model.rows) { row in
                let picked = model.isPicked(row)
                HStack(spacing: 10) {
                    Button {
                        model.toggle(row)
                    } label: {
                        Image(systemName: picked ? "checkmark.square.fill" : "square")
                            .foregroundStyle(picked ? Color.accentColor : .secondary)
                            .imageScale(.large)
                    }
                    .buttonStyle(.borderless)
                    VStack(alignment: .leading, spacing: 1) {
                        CopyableText(row.address, font: .callout.monospaced())
                        Text(verbatim: row.path)
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                    }
                    Spacer(minLength: 0)
                }
                .padding(.vertical, 2)
                .contentShape(Rectangle())
                .onTapGesture { model.toggle(row) }
            }
            if !model.picks.isEmpty {
                Text("\(model.picks.count) selected")
                    .font(.caption)
                    .foregroundStyle(Color.accentColor)
            }
        }
    }

    private var pager: some View {
        HStack(spacing: 8) {
            Button(action: model.previousPage) {
                Image(systemName: "chevron.left")
            }
            .disabled(model.start == 0)
            .help("Previous page")
            Spacer(minLength: 0)
            Text(verbatim: "#\(model.start) – #\(model.start + MnemonicImport.pageSize - 1)")
                .monospacedDigit()
                .font(.callout)
            Spacer(minLength: 0)
            TextField("Index", value: $jumpTo, format: .number)
                .frame(width: 80)
                .onSubmit(jump)
            Button("Go", action: jump)
                .disabled(jumpTo == nil)
            Button(action: model.nextPage) {
                Image(systemName: "chevron.right")
            }
            .disabled(model.start >= MnemonicImport.maxStart)
            .help("Next page")
        }
        .buttonStyle(.borderless)
    }

    private func jump() {
        guard let jumpTo, jumpTo >= 0 else { return }
        model.go(to: UInt32(min(jumpTo, Int(MnemonicImport.maxStart))))
        self.jumpTo = nil
    }
}

private extension View {
    /// No auto-capitalisation on iOS, where the keyboard would otherwise
    /// capitalise the first word. (A ’ that smart punctuation makes of ' in a
    /// path is accepted by `Bip32.parsePath`.)
    @ViewBuilder
    func plainWordEntry() -> some View {
        #if os(iOS)
        self.textInputAutocapitalization(.never)
            .keyboardType(.asciiCapable)
        #else
        self
        #endif
    }
}
