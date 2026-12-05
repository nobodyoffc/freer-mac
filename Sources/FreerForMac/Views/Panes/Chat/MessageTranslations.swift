import SwiftUI
import NaturalLanguage
import Translation
import FCDomain

/// Chat messages translated on this device, shown under their bubbles.
///
/// Apple's Translation framework does the work on the device, so the words
/// never leave it; its language models are the system's, downloaded by the
/// system after it asks, and managed in Settings › General › Language &
/// Region › Translation Languages. Needs macOS 15 / iOS 18; on older
/// systems the menu item is not offered.
///
/// Translations are kept in memory only — never on disk, never in DOCK: a
/// decrypted message's translation is as private as the message. Each is
/// tied to the words it was made from, so an edited message drops it.
///
/// Android has no counterpart: ML Kit would have doubled the APK and reports
/// usage to Google, so translation there was dropped.
@MainActor
final class MessageTranslations: ObservableObject {

    static let shared = MessageTranslations()

    enum State: Equatable {
        case working
        /// Waiting on the system to download this language, named here.
        /// The system's download sheet draws its own bar, which on macOS
        /// often sits still until the end; this row keeps moving meanwhile.
        case downloading(String)
        /// The translation, and the name of the language it was made from.
        case done(text: String, from: String)
        /// The message is already in the reader's language, named here.
        case sameLanguage(String)
        case failed(String)

        var isPending: Bool {
            switch self {
            case .working, .downloading: return true
            default: return false
            }
        }
    }

    private struct Entry {
        let madeFrom: String
        var state: State
    }

    private struct Request {
        let id: String
        let madeFrom: String
        let text: String
        let source: Locale.Language?
    }

    @Published private var entries: [String: Entry] = [:]
    /// Oldest first, so the oldest goes when there are too many.
    private var order: [String] = []
    private static let maxKept = 300

    private var queue: [Request] = []
    /// The source language the next session is for; nil lets the system tell.
    private(set) var nextSource: Locale.Language?
    /// Bumped when a session is wanted; ``TranslationHost`` watches it.
    @Published private(set) var wanted = 0
    private var running = false

    private init() {}

    /// Whether translating is possible on this system.
    static var isAvailable: Bool {
        if #available(macOS 15.0, iOS 18.0, *) { return true }
        return false
    }

    /// The language translations are made into: the reader's own.
    static var target: Locale.Language {
        Locale.Language(identifier: Locale.preferredLanguages.first ?? "en")
    }

    // MARK: - what a row shows

    /// What is under `message`, or nil. An entry made from words the
    /// message no longer has is not shown.
    func state(of message: ImMessage) -> State? {
        guard let id = message.id, !message.isWithdrawn, let entry = entries[id],
              entry.madeFrom == message.content else { return nil }
        return entry.state
    }

    func isShown(_ message: ImMessage) -> Bool {
        state(of: message) != nil
    }

    func hide(_ message: ImMessage) {
        guard let id = message.id else { return }
        entries[id] = nil
        order.removeAll { $0 == id }
        queue.removeAll { $0.id == id }
    }

    // MARK: - translating

    /// Translate `text`, the words of `message`, into the reader's language.
    func translate(_ message: ImMessage, text: String) {
        guard let id = message.id, let content = message.content else { return }
        let target = Self.target
        let source = Self.detect(text)
        if let source, Self.sameLanguage(source, target) {
            put(id, Entry(madeFrom: content, state: .sameLanguage(Self.name(of: target))))
            return
        }
        put(id, Entry(madeFrom: content, state: .working))
        queue.removeAll { $0.id == id }
        queue.append(Request(id: id, madeFrom: content, text: text, source: source))
        if !running { askForSession() }
    }

    private func askForSession() {
        guard let first = queue.first else { return }
        nextSource = first.source
        running = true
        wanted += 1
    }

    /// Called by ``TranslationHost`` with a session for ``nextSource``:
    /// translates every waiting message in that language, then asks for the
    /// next language's session if any are left.
    @available(macOS 15.0, iOS 18.0, *)
    func run(_ session: TranslationSession) async {
        let source = nextSource
        let batch = queue.filter { $0.source == source }
        queue.removeAll { $0.source == source }
        if let source,
           await LanguageAvailability().status(from: source, to: Self.target) == .supported {
            // Supported but not installed: the first translate brings up the download.
            let downloading = State.downloading(Self.name(of: source))
            for request in batch {
                guard let entry = entries[request.id], entry.madeFrom == request.madeFrom,
                      entry.state.isPending else { continue }
                entries[request.id] = Entry(madeFrom: request.madeFrom, state: downloading)
            }
        }
        for request in batch {
            let state: State?
            do {
                let response = try await session.translate(request.text)
                state = .done(text: response.targetText, from: Self.name(of: response.sourceLanguage))
            } catch {
                state = Self.describe(error)
            }
            // Hidden, or edited, while it was being made: leave the row as it is.
            guard let entry = entries[request.id], entry.madeFrom == request.madeFrom,
                  entry.state.isPending else { continue }
            if let state {
                entries[request.id] = Entry(madeFrom: request.madeFrom, state: state)
            } else {
                hide(id: request.id)
            }
        }
        running = false
        askForSession()
    }

    private func put(_ id: String, _ entry: Entry) {
        entries[id] = entry
        order.removeAll { $0 == id }
        order.append(id)
        while order.count > Self.maxKept {
            entries[order.removeFirst()] = nil
        }
    }

    private func hide(id: String) {
        entries[id] = nil
        order.removeAll { $0 == id }
    }

    /// What a failure shows; nil when the user cancelled (the row just goes).
    @available(macOS 15.0, iOS 18.0, *)
    private static func describe(_ error: Error) -> State? {
        if error is CancellationError { return nil }
        if let cocoa = error as? CocoaError, cocoa.code == .userCancelled { return nil }
        if let translation = error as? TranslationError {
            switch translation {
            case .unsupportedSourceLanguage, .unsupportedTargetLanguage, .unsupportedLanguagePairing:
                return .failed(String(localized: "This language can't be translated on this device."))
            case .unableToIdentifyLanguage:
                return .failed(String(localized: "Couldn't tell which language this message is in."))
            default:
                break
            }
        }
        return .failed(String(localized: "Couldn't translate this message."))
    }

    // MARK: - languages

    private static func detect(_ text: String) -> Locale.Language? {
        let recognizer = NLLanguageRecognizer()
        recognizer.processString(text)
        guard let language = recognizer.dominantLanguage, language != .undetermined else { return nil }
        return Locale.Language(identifier: language.rawValue)
    }

    /// Same language, and the same script when both name one — so a
    /// Traditional Chinese message is still translated for a Simplified reader.
    private static func sameLanguage(_ a: Locale.Language, _ b: Locale.Language) -> Bool {
        guard let codeA = a.languageCode, codeA == b.languageCode else { return false }
        if let scriptA = a.script, let scriptB = b.script { return scriptA == scriptB }
        return true
    }

    static func name(of language: Locale.Language) -> String {
        Locale.current.localizedString(forIdentifier: language.minimalIdentifier)
            ?? language.minimalIdentifier
    }
}

/// Gives ``MessageTranslations`` a translation session whenever it wants one.
/// It sits on the transcript, so the system's model-download prompt appears
/// over the chat it was asked from.
struct TranslationHost: ViewModifier {
    @ObservedObject var store: MessageTranslations

    func body(content: Content) -> some View {
        if #available(macOS 15.0, iOS 18.0, *) {
            content.modifier(SessionModifier(store: store))
        } else {
            content
        }
    }

    @available(macOS 15.0, iOS 18.0, *)
    private struct SessionModifier: ViewModifier {
        @ObservedObject var store: MessageTranslations
        @State private var configuration: TranslationSession.Configuration?

        func body(content: Content) -> some View {
            content
                .translationTask(configuration) { session in
                    await store.run(session)
                }
                .onChange(of: store.wanted) { _, _ in
                    let source = store.nextSource
                    let target = MessageTranslations.target
                    if configuration?.source == source, configuration?.target == target {
                        configuration?.invalidate()
                    } else {
                        configuration = .init(source: source, target: target)
                    }
                }
        }
    }
}

/// The translation under a bubble, with what it was made from and a Hide button.
struct TranslationRow: View {
    let state: MessageTranslations.State
    let onHide: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            switch state {
            case .working:
                HStack(spacing: 6) {
                    ProgressView().controlSize(.small)
                    Text("Translating…").foregroundStyle(.secondary)
                }
            case .downloading(let name):
                HStack(spacing: 6) {
                    ProgressView().controlSize(.small)
                    Text("Downloading \(name) for translation…").foregroundStyle(.secondary)
                }
            case .done(let text, _):
                Text(text).textSelection(.enabled)
            case .sameLanguage(let name):
                Text("This message is already in \(name).").foregroundStyle(.secondary)
            case .failed(let why):
                Text(why).foregroundStyle(.secondary)
            }
            HStack(spacing: 6) {
                if case .done(_, let from) = state {
                    Text("Translated from \(from)")
                }
                Button("Hide", action: onHide)
                    .buttonStyle(.borderless)
            }
            .font(.caption2)
            .foregroundStyle(.tertiary)
        }
        .font(.callout)
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .background(
            RoundedRectangle(cornerRadius: 10)
                .strokeBorder(Color.secondary.opacity(0.3), lineWidth: 1)
        )
    }
}
