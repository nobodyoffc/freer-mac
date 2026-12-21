import SwiftUI
import FCCore
import FCDomain
import FCUI

/// The Records button's sheet on ``RateRecordSheet``: every `rate` row
/// carved on one record, before the user adds theirs.
///
/// The detail sheets already show ``RatingHistoryView`` inline; this
/// puts the same list one click from the rating itself, which is where
/// Android's Rate page has its Records button (`ItemRatesActivity`).
struct RatingRecordsSheet: View {

    let session: ActiveSession
    let kind: RatableKind
    let subjectId: String
    let title: String
    let onClose: () -> Void

    var body: some View {
        VStack(spacing: 0) {
            RecordsSheetHeader(title: title, subtitle: kind.label)
            Divider()
            ScrollView {
                RatingHistoryView(session: session, kind: kind, subjectId: subjectId)
                    .padding(16)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            Divider()
            RecordsSheetFooter(onClose: onClose)
        }
        .frame(width: 540, height: 600)
    }
}

/// The Records button's sheet on ``RateFreerSheet``: every FEIP16
/// good/bad rating one FID has received, newest first.
struct FidRatingRecordsSheet: View {

    let session: ActiveSession
    let fid: String
    let onClose: () -> Void

    var body: some View {
        VStack(spacing: 0) {
            RecordsSheetHeader(
                title: String(localized: "Ratings"),
                subtitle: fid.elidingMiddle(head: 8, tail: 8)
            )
            Divider()
            ScrollView {
                FidRatingHistoryView(session: session, fid: fid)
                    .padding(16)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            Divider()
            RecordsSheetFooter(onClose: onClose)
        }
        .frame(width: 540, height: 600)
    }
}

/// The ratings one FID has received: rater, good or bad, the coin-days
/// behind it, time and reason. The FEIP16 counterpart of
/// ``RatingHistoryView``.
struct FidRatingHistoryView: View {

    let session: ActiveSession
    let fid: String

    private static let pageSize = 25

    @State private var rows: [RepuHist] = []
    @State private var cursor: [String]?
    @State private var total: Int64?
    @State private var loading = false
    @State private var loadError: String?
    @State private var loadedOnce = false

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                Text("Ratings").font(.caption).foregroundStyle(.secondary)
                if let total, total > 0 {
                    Text("\(total)")
                        .font(.caption2.monospacedDigit())
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1)
                        .background(Capsule().fill(Color.secondary.opacity(0.15)))
                        .foregroundStyle(.secondary)
                }
                Spacer(minLength: 0)
                if loading && !rows.isEmpty { ProgressView().controlSize(.small) }
            }

            if let loadError {
                CopyableText(loadError, font: .caption, color: .orange)
                    .fixedSize(horizontal: false, vertical: true)
            }

            if rows.isEmpty {
                if loading {
                    HStack(spacing: 6) {
                        ProgressView().controlSize(.small)
                        Text("Reading ratings…").font(.caption).foregroundStyle(.secondary)
                    }
                } else if loadedOnce && loadError == nil {
                    Text("Nobody has rated this FID").font(.caption).foregroundStyle(.secondary)
                }
            } else {
                VStack(alignment: .leading, spacing: 0) {
                    ForEach(Array(rows.enumerated()), id: \.offset) { index, row in
                        if index > 0 { Divider() }
                        rowView(row)
                    }
                }
                .background(
                    RoundedRectangle(cornerRadius: 8)
                        .fill(Color(NSColor.controlBackgroundColor))
                )

                if cursor != nil {
                    Button {
                        Task { await load(more: true) }
                    } label: {
                        if loading { ProgressView().controlSize(.small) } else { Text("Load more") }
                    }
                    .buttonStyle(.link)
                    .disabled(loading)
                }
            }
        }
        .task(id: fid) { await load(more: false) }
    }

    private func rowView(_ row: RepuHist) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: row.kind == .good ? "hand.thumbsup.fill"
                            : row.kind == .bad ? "hand.thumbsdown.fill" : "questionmark.circle")
                .foregroundStyle(row.kind == .good ? Color.green
                                 : row.kind == .bad ? Color.red : Color.secondary)
                .frame(width: 26, height: 26)
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 8) {
                    FidValue(row.rater)
                    Spacer(minLength: 0)
                    Text(row.hot.map { String(localized: "\(RateRecordSheet.grouped($0)) CDD") }
                         ?? String(localized: "weight unknown"))
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                if let cause = row.cause?.trimmingCharacters(in: .whitespacesAndNewlines), !cause.isEmpty {
                    CopyableText(cause, font: .caption)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if let time = row.time {
                    let seconds = time > 10_000_000_000 ? Double(time) / 1000 : Double(time)
                    Text(RateRecordSheet.stamp.string(from: Date(timeIntervalSince1970: seconds)))
                        .font(.caption2).foregroundStyle(.tertiary)
                }
            }
        }
        .padding(10)
    }

    private func load(more: Bool) async {
        if loading { return }
        loading = true
        loadError = nil
        defer { loading = false; loadedOnce = true }
        do {
            let page = try await session.reputationService.received(
                by: fid, after: more ? cursor : nil, size: Self.pageSize
            )
            if more {
                // By id, so a page boundary inside one height cannot
                // repeat a rating as a second opinion.
                let known = Set(rows.compactMap(\.id))
                rows.append(contentsOf: page.ratings.filter { $0.id.map { !known.contains($0) } ?? true })
            } else {
                rows = page.ratings
            }
            if let t = page.total { total = t }
            cursor = page.ratings.count < Self.pageSize ? nil : (page.last ?? page.ratings.last?.cursor)
        } catch {
            loadError = String(localized: "Couldn't read the ratings — \(String(describing: error))")
        }
    }
}

private struct RecordsSheetHeader: View {
    let title: String
    let subtitle: String

    var body: some View {
        HStack {
            VStack(alignment: .leading, spacing: 3) {
                Text("Records").font(.title3.bold())
                Text("\(subtitle) · \(title)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            Spacer()
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
    }
}

private struct RecordsSheetFooter: View {
    let onClose: () -> Void

    var body: some View {
        HStack {
            Spacer()
            Button("Done", action: onClose).keyboardShortcut(.defaultAction)
        }
        .padding(12)
    }
}
