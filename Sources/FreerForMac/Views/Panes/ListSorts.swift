import Foundation
import FCDomain

/// The sorts of the lists kept on this device that have no chain index
/// behind them — the same choices as Android's. Each list's own order
/// (nil in ``SortMenu``) stays the default.

enum ContactSort: String, CaseIterable, Hashable {
    case updated, name, fid
    var label: String {
        switch self {
        case .updated: return String(localized: "Updated")
        case .name: return String(localized: "Name")
        case .fid: return "FID"
        }
    }
    func value(_ c: Contact) -> Any? {
        switch self {
        case .updated: return c.updatedAt
        case .name: return c.name.lowercased()
        case .fid: return c.id
        }
    }
}

enum MailSort: String, CaseIterable, Hashable {
    case time, sender, recipient
    var label: String {
        switch self {
        case .time: return String(localized: "Time")
        case .sender: return String(localized: "Sender")
        case .recipient: return String(localized: "Recipient")
        }
    }
    func value(_ m: Mail) -> Any? {
        switch self {
        case .time: return m.birthTime ?? m.birthHeight
        case .sender: return (m.fromName ?? m.from)?.lowercased()
        case .recipient: return (m.toName ?? m.to)?.lowercased()
        }
    }
}

enum SecretSort: String, CaseIterable, Hashable {
    case updated, title, type, saved
    var label: String {
        switch self {
        case .updated: return String(localized: "Updated")
        case .title: return String(localized: "Title")
        case .type: return String(localized: "Type")
        case .saved: return String(localized: "Saved")
        }
    }
    func value(_ s: Secret) -> Any? {
        switch self {
        case .updated: return s.updatedAt
        case .title: return s.name.lowercased()
        case .type: return s.type?.lowercased()
        case .saved: return s.addedAt
        }
    }
}

enum FileSort: String, CaseIterable, Hashable {
    case recent, added, name, size, type
    var label: String {
        switch self {
        case .recent: return String(localized: "Recent")
        case .added: return String(localized: "Added")
        case .name: return String(localized: "Name")
        case .size: return String(localized: "Size")
        case .type: return String(localized: "Type")
        }
    }
    func value(_ h: Hat) -> Any? {
        switch self {
        case .recent: return h.last
        case .added: return h.born
        case .name: return h.name?.lowercased()
        case .size: return h.size
        case .type: return h.types?.first?.lowercased()
        }
    }
}
