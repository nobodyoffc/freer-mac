import Foundation
import FCDomain

/// Sidebar selection in ``HomeView``. Each case maps to one detail
/// pane.
///
/// **Every case appears in the sidebar automatically.** The sidebar
/// iterates `allCases` grouped by ``group``, and the detail view
/// switches exhaustively, so adding a case here is the only edit
/// needed to ship a new pane — and forgetting the detail arm is a
/// compile error.
///
/// This used to be a claim rather than a fact: the sidebar hardcoded
/// two arrays of cases, so a new case compiled fine, satisfied the
/// exhaustive switch, and was still unreachable because nothing listed
/// it. That is exactly how the Files pane shipped invisible.
enum WalletPane: String, Hashable, CaseIterable, Identifiable {
    // Wallet. Cash sits above Transactions because the coins you hold
    // are the state, and the transactions are the history of it.
    // Compose is a tab inside Send because it is the same act with the
    // decisions handed back to you.
    case overview
    case send
    case cash
    case transactions

    // Chat. One entry per flavour rather than one pane with four tabs:
    // the four are four security models — a square is public, a room is
    // sealed to a membership only its owner knows, a team to one the
    // chain publishes, a talk to one person — and the defence against
    // posting a private message into a public square is that the two are
    // never one tab-click apart. Android keeps them as four activities
    // for the same reason. All four render the same ``ChatView``, kept
    // alive across them so drafts and queued sends survive the switch;
    // see ``HomeView``'s detail column.
    case talk
    case square
    case room
    case team

    // Society
    case contacts
    case mail
    case news
    /// The First FCH board. Under Society rather than System because it
    /// is other people asking you for something, not a setting — and
    /// last in the group because it is the one you visit on purpose
    /// rather than the one that fills up on its own.
    case helpBeginners

    // Personal
    /// Everything waiting for this identity's answer, one row each —
    /// Android's Todo and the iOS Todo tile. Under Personal rather than
    /// Society: the questions come from other people, but the list is
    /// your own to-do, and first because it is the one that fills up.
    case todo
    case files
    case secrets

    // Finance
    case proofs
    case tokens

    // Publish
    case publishText
    case publishImage
    case publishSound
    case publishVideo
    case publishStatement

    // Construct
    case protocols
    case services
    case codes
    case apps

    // Tools
    case crypto
    case convert
    /// SSH, with an ed25519 key derived from the main FID. Sits under
    /// Tools rather than System because it is a workbench you point at
    /// something, not a setting.
    ///
    /// **Called SSH in the sidebar, not Terminal.** What you pick it
    /// for is a server you keep somewhere, and the terminal is only how
    /// you end up talking to it — "Terminal" next to Crypto and
    /// Converter reads as the Mac's own Terminal.app, which this is
    /// not. The pane's type keeps the old name for a reason of its own,
    /// spelled out in ``TerminalPaneView``.
    case ssh
    /// Release Sync: carve the protocols, codes and apps of a GitHub
    /// release. A workbench pointed at your repos, so it sits with SSH.
    case releaseSync

    // System
    case logs
    case settings

    var id: String { rawValue }

    /// Sidebar heading a pane sits under. Declaration order within a
    /// group is the display order, and the order of these cases is the
    /// order of the headings.
    enum Group: String, CaseIterable, Identifiable {
        /// Your own money: what you hold, what you move, what moved.
        case wallet = "Wallet"
        /// Talk, Square, Room and Team — the four kinds of conversation,
        /// each over a DOCK.
        case chat = "Chat"
        /// Everything addressed to or from other people.
        case society = "Society"
        /// Yours alone: nothing here is sent anywhere by opening it.
        case personal = "Personal"
        /// Value that isn't the base coin — proofs of a contract's
        /// state, and the tokens issued against them.
        case finance = "Finance"
        /// Putting something on chain for everyone — one pane per kind
        /// of thing published.
        case publish = "Publish"
        /// Protocol, Service, Code and App — the four records that
        /// register what the network is *made of*, as opposed to what
        /// passes through it. They share one lifecycle (publish →
        /// update → stop ⇄ recover → close), one owner-and-waiters
        /// shape and one rate op, so they share a heading.
        case construct = "Construct"
        /// Workbenches: you point them at something rather than
        /// browsing what the chain holds. Crypto and Converter act on
        /// whatever you paste in and keep nothing; SSH is the one
        /// that saves records of its own — the servers you connect to.
        case tools = "Tools"
        /// The app itself. Last, because it is about the app rather
        /// than about anything you do with it.
        case system = "System"

        var id: String { rawValue }

        /// The heading as shown. The raw value is the identity and stays
        /// English; this is what the sidebar draws.
        var title: String {
            switch self {
            case .wallet:    return String(localized: "Wallet")
            case .chat:      return String(localized: "Chat")
            case .society:   return String(localized: "Society")
            case .personal:  return String(localized: "Personal")
            case .finance:   return String(localized: "Finance")
            case .publish:   return String(localized: "Publish")
            case .construct: return String(localized: "Construct")
            case .tools:     return String(localized: "Tools")
            case .system:    return String(localized: "System")
            }
        }
    }

    var group: Group {
        switch self {
        case .overview, .send, .cash, .transactions:
            return .wallet
        case .talk, .square, .room, .team:
            return .chat
        case .contacts, .mail, .news, .helpBeginners:
            return .society
        case .todo, .files, .secrets:
            return .personal
        case .proofs, .tokens:
            return .finance
        case .publishText, .publishStatement, .publishImage, .publishSound, .publishVideo:
            return .publish
        case .protocols, .services, .codes, .apps:
            return .construct
        case .crypto, .convert, .ssh, .releaseSync:
            return .tools
        case .logs, .settings:
            return .system
        }
    }

    /// Panes in this group, in declaration order.
    static func panes(in group: Group) -> [WalletPane] {
        allCases.filter { $0.group == group }
    }

    var title: String {
        switch self {
        case .overview:     return String(localized: "Overview")
        case .send:         return String(localized: "Send")
        case .cash:         return String(localized: "Cash")
        case .transactions: return String(localized: "Transactions")
        case .todo:         return String(localized: "Todo")
        case .contacts:     return String(localized: "Contacts")
        case .talk:         return String(localized: "Talk")
        case .square:       return String(localized: "Square")
        case .room:         return String(localized: "Room")
        case .team:         return String(localized: "Team")
        case .mail:         return String(localized: "Cmail")
        case .news:         return String(localized: "News")
        case .helpBeginners: return String(localized: "Help beginners")
        case .proofs:       return String(localized: "Proofs")
        case .tokens:       return String(localized: "Tokens")
        case .files:        return String(localized: "Files")
        case .secrets:      return String(localized: "Secrets")
        case .publishText:  return String(localized: "Text")
        case .publishStatement: return String(localized: "Statement")
        case .publishImage: return String(localized: "Image")
        case .publishSound: return String(localized: "Sound")
        case .publishVideo: return String(localized: "Video")
        case .protocols:    return String(localized: "Protocols")
        case .services:     return String(localized: "Services")
        case .codes:        return String(localized: "Code")
        case .apps:         return String(localized: "Apps")
        case .crypto:       return String(localized: "Crypto")
        case .convert:      return String(localized: "Converter")
        case .ssh:          return "SSH"
        case .releaseSync:  return String(localized: "Release Sync")
        case .logs:         return String(localized: "Logs")
        case .settings:     return String(localized: "Settings")
        }
    }

    /// Whether this pane is useless without a private key for the
    /// live FID.
    ///
    /// **The predicate is capability, not "is this the main FID".** A
    /// servant has a key (``KeyKind/canSign``), and a multisig FID will
    /// once co-signing ships, so a rule written against `liveFid ==
    /// mainFid` would close the very panes those identities exist to
    /// use. Gating on ``ActiveSession/canSign`` means they open by
    /// themselves the day they get a key.
    ///
    /// Two independent reasons put a pane here, and Chat and Mail have
    /// both:
    ///
    ///   - **Nothing to read.** Every message in a DOCK and every HAT on
    ///     a DISK is sealed to its FID's key. Without one, Chat and Mail
    ///     render a wall of ciphertext and Secrets renders nothing.
    ///
    /// Plus, for the DOCK-backed pair: a DOCK connection *is* a FUDP
    /// handshake, which needs the connecting FID's privkey (see
    /// ``DockRegistry/Connect``). A watch-only identity cannot open the
    /// socket, never mind decrypt what comes back.
    ///
    /// **The Publish panes used to be here, and are not any more.** The
    /// note that put them here said they were "carve forms with no
    /// browse mode at all", which was true of the placeholders and
    /// false the moment Phase 8.8 shipped: every one of them opens on a
    /// **Discover** tab that reads the whole chain's shelf, and nothing
    /// a published record holds is encrypted — that is the point of
    /// publishing. `PublishService` says so in its own header ("no key
    /// is needed to read"). So they browse like Proofs and Tokens do,
    /// with their compose buttons gated on `canSign` one by one.
    ///
    /// **What is deliberately *not* here.** Reading is not writing.
    /// News is public chain data and says so in its own header. Proofs
    /// and Tokens list what the live FID holds — "a token ledger is
    /// public, so a watch-only identity can watch a balance it cannot
    /// move". Contacts, Files and the four Construct panes all have
    /// real browse modes, and their write buttons are already gated on
    /// `canSign` one by one. Closing those would be the odd result of
    /// showing a watched FID's coins in Wallet while hiding its tokens.
    ///
    /// **SSH is the case that proves the rule.** It plainly needs
    /// a private key — it cannot authenticate without one — and it is
    /// still not here, because the key it needs is the **main** FID's,
    /// derived through `ActiveSession.sshIdentity()`, and that is
    /// available whenever the vault is unlocked. `needsKey` asks about
    /// the *live* identity, so putting SSH here would close your
    /// servers the moment you switched to a watched FID to look at a
    /// balance. The pane raises its own banner in the one case that
    /// really does close it: a main FID with no privkey.
    var needsKey: Bool {
        switch self {
        case .todo, .talk, .square, .room, .team, .mail, .secrets:
            return true
        case .overview, .send, .cash, .transactions,
             .contacts, .news, .helpBeginners, .proofs, .tokens, .files,
             .publishText, .publishStatement, .publishImage, .publishSound, .publishVideo,
             .protocols, .services, .codes, .apps,
             .crypto, .convert, .ssh, .releaseSync, .logs, .settings:
            return false
        }
    }

    /// Why this pane is closed, for the sidebar tooltip. Nil when it is
    /// open.
    var closedReason: String? {
        switch self {
        case .todo, .talk, .square, .room, .team, .mail:
            return String(localized: "Watch-only identity — no key to open a DOCK with, or to decrypt what it holds. Switch to your main FID.")
        case .secrets:
            return String(localized: "Watch-only identity — no key to decrypt these with. Switch to your main FID.")
        default:
            return nil
        }
    }

    var systemImage: String {
        switch self {
        case .overview:     return "house"
        case .send:         return "paperplane"
        case .cash:         return "banknote"
        case .transactions: return "list.bullet"
        case .todo:         return "checklist"
        case .contacts:     return "person.2"
        case .talk, .square, .room, .team:
            return ChatModeStyle.of(chatMode ?? .p2p).systemImage
        case .mail:         return "envelope"
        case .news:         return "newspaper"
        case .helpBeginners: return "hand.raised"
        case .proofs:       return "checkmark.seal"
        case .tokens:       return "circle.grid.2x2"
        case .files:        return "folder"
        case .secrets:      return "lock.shield"
        case .publishText:  return "doc.text"
        case .publishStatement: return "text.quote"
        case .publishImage: return "photo"
        case .publishSound: return "waveform"
        case .publishVideo: return "film"
        case .protocols:    return "doc.text.magnifyingglass"
        case .services:     return "server.rack"
        case .codes:        return "chevron.left.forwardslash.chevron.right"
        case .apps:         return "app.badge"
        case .crypto:       return "wrench.and.screwdriver"
        case .convert:      return "arrow.left.arrow.right"
        case .ssh:          return "terminal"
        case .releaseSync:  return "shippingbox"
        case .logs:         return "exclamationmark.bubble"
        case .settings:     return "gearshape"
        }
    }
}

extension WalletPane {
    /// The chat flavour this pane shows, or nil for every non-chat pane.
    var chatMode: ImType? {
        switch self {
        case .talk: return .p2p
        case .square: return .square
        case .room: return .room
        case .team: return .team
        default: return nil
        }
    }

    /// The pane that shows `mode`.
    init(chatMode mode: ImType) {
        switch mode {
        case .p2p: self = .talk
        case .square: self = .square
        case .room: self = .room
        case .team: self = .team
        }
    }

    /// The Publish kind whose followed records this pane's Following
    /// tab shows, for its sidebar badge.
    var followedKind: FollowedKind? {
        switch self {
        case .publishText: return .text
        case .publishStatement: return .statement
        case .publishImage: return .image
        case .publishSound: return .sound
        case .publishVideo: return .video
        default: return nil
        }
    }
}
