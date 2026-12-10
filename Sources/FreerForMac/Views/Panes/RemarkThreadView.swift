import SwiftUI
import AppKit
import FCCore
import FCDomain
import FCUI

/// The remarks anchored to one published record, and the composer that
/// adds another — FEIP22, as a strip that sits under whatever it is
/// remarking on.
///
/// **One view for the whole Publish family.** A remark's target is
/// `onId`, which this app fills with the target's *record id*, and a
/// record id is a record id whether the thing it names is a text, an
/// image, a sound, a video or another remark. So this takes an id and
/// nothing else about what it belongs to: the reader sheets differ in
/// how they show a work, not in how they carry a conversation, and a
/// second copy of this is where the two would start disagreeing about
/// what `onId` means.
///
/// **Two views of one thread.** At first the strip lists the remarks
/// on the record itself. "All remarks and replies" turns it into the
/// whole thread — every remark whose indexer-made `rootId` is this
/// record, read in one search and nested by `onId` — indented up to
/// ``maxIndent`` levels, deeper replies staying at that level under
/// the title of the remark they answer. Reply on any row writes a
/// remark on that remark.
struct RemarkThreadView: View {
    @Environment(\.inspectFid) private var inspectFid
    let session: ActiveSession
    /// The record being remarked on — its publish txid.
    let targetId: String
    /// FID → display name, resolved by whoever owns the surrounding
    /// pane; a thread has no directory of its own.
    let name: (String) -> String?

    /// How many levels the whole thread indents.
    private static let maxIndent = 3
    /// How many remarks of the whole thread one read brings.
    private static let threadPage = 100

    @State private var remarks: [Remark] = []
    @State private var loadingRemarks = false
    @State private var remarkError: String?

    @State private var showWholeThread = false
    @State private var thread: [Remark] = []
    @State private var threadLast: [String]?
    @State private var threadHasMore = false
    @State private var loadingThread = false
    /// Live remarks in the whole thread, replies included; nil until read.
    @State private var threadCount: Int64?

    @State private var remarkTitle = ""
    @State private var remarkNote = ""
    @State private var remarkBody = ""
    @State private var showRemarkComposer = false
    /// The remark being replied to; nil writes on the record itself.
    @State private var replyTo: Remark?
    @State private var posting = false
    @State private var actionNote: String?

    // MARK: - remarks

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text(showWholeThread ? "Remarks and replies" : "Remarks").font(.headline)
                if loadingRemarks || loadingThread { ProgressView().controlSize(.small) }
                Spacer()
                Button(showRemarkComposer ? "Cancel" : "Add a remark") {
                    replyTo = nil
                    showRemarkComposer.toggle()
                }
                .controlSize(.regular)
                .disabled(!session.canSign)
                .help(session.canSign
                      ? "Anchor a remark to this record"
                      : "Watch-only identity — no key to sign a carve with")
            }

            if showRemarkComposer { remarkComposer }

            if let e = remarkError {
                CopyableText(e, font: .caption).foregroundStyle(.red)
            }
            if let n = actionNote {
                CopyableText(n, font: .caption).foregroundStyle(.green)
            }

            if showWholeThread {
                wholeThread
            } else {
                directRemarks
            }
        }
        .onAppear {
            guard remarks.isEmpty, !loadingRemarks else { return }
            Task { await loadRemarks() }
        }
        .sheet(item: $ratingTarget) { remark in
            RateRecordSheet(
                session: session,
                kind: .remark,
                subjectId: remark.id,
                title: remark.title ?? String(localized: "Untitled remark"),
                owner: remark.publisher,
                currentRate: remark.tRate,
                currentCdd: remark.tCdd,
                onDone: { _ in
                    ratingTarget = nil
                    // The mean the row shows moves only when the chain
                    // re-indexes, so re-read rather than guess at it.
                    Task { await reload() }
                },
                onCancel: { ratingTarget = nil }
            )
        }
    }

    // MARK: - the two lists

    @ViewBuilder
    private var directRemarks: some View {
        if remarks.isEmpty && !loadingRemarks {
            Text("Nobody has remarked on this. A remark is its own on-chain record anchored to this one — it costs a carve, which is what keeps a thread from being free to flood.")
                .font(.caption)
                .foregroundStyle(.secondary)
        } else {
            ForEach(remarks) { remark in
                remarkRow(remark, level: 0, parentTitle: nil)
                Divider()
            }
        }
        if let n = threadCount, n > 0 {
            Button("All remarks and replies (\(n))") {
                showWholeThread = true
                Task { await loadThread(fresh: true) }
            }
            .buttonStyle(.link)
            .font(.callout)
        }
    }

    @ViewBuilder
    private var wholeThread: some View {
        Button("Only the remarks on this") { showWholeThread = false }
            .buttonStyle(.link)
            .font(.callout)
        let rows = threadRows
        if rows.isEmpty && !loadingThread {
            Text("Nobody has remarked on this. A remark is its own on-chain record anchored to this one — it costs a carve, which is what keeps a thread from being free to flood.")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        ForEach(rows) { row in
            remarkRow(row.remark, level: row.level, parentTitle: row.parentTitle)
            Divider()
        }
        if threadHasMore {
            Button("Load more") { Task { await loadThread(fresh: false) } }
                .disabled(loadingThread)
        }
    }

    /// One remark of the whole thread, where it sits in the tree.
    private struct ThreadRow: Identifiable {
        let remark: Remark
        let level: Int
        let parentTitle: String?
        var id: String { remark.id }
    }

    /// The thread nested by `onId`, depth first in carve order. A
    /// remark whose parent is not loaded heads its own branch; a
    /// deleted remark shows only while a live reply hangs under it.
    private var threadRows: [ThreadRow] {
        let ids = Set(thread.map(\.id))
        let byId = Dictionary(thread.map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
        var children: [String: [Remark]] = [:]
        var tops: [Remark] = []
        for remark in thread {
            if let parent = remark.onId, parent != remark.id, ids.contains(parent) {
                children[parent, default: []].append(remark)
            } else {
                tops.append(remark)
            }
        }
        func hasLive(_ remark: Remark) -> Bool {
            (children[remark.id] ?? []).contains { !$0.isDeleted || hasLive($0) }
        }
        var out: [ThreadRow] = []
        func add(_ remark: Remark, _ level: Int) {
            if remark.isDeleted && !hasLive(remark) { return }
            let parentTitle = level > Self.maxIndent ? byId[remark.onId ?? ""].map(\.name) : nil
            out.append(ThreadRow(remark: remark, level: level, parentTitle: parentTitle))
            for reply in children[remark.id] ?? [] { add(reply, level + 1) }
        }
        tops.forEach { add($0, 0) }
        return out
    }

    // MARK: - the composer

    private var remarkComposer: some View {
        VStack(alignment: .leading, spacing: 10) {
            if let parent = replyTo {
                HStack(spacing: 6) {
                    Text(String(localized: "Replying to: \(parent.name)"))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                    Button { replyTo = nil } label: { Image(systemName: "xmark.circle.fill") }
                        .buttonStyle(.plain)
                        .foregroundStyle(.tertiary)
                        .help("Remark on the record instead")
                }
            }
            // Each field says what it is *and* where it lands. The two
            // are different questions and a placeholder that answers
            // only the second reads as a description of the field above
            // it — which is exactly how "A line, carved on chain" got
            // mistaken for the title.
            LabeledField(String(localized: "Title")) {
                VStack(alignment: .leading, spacing: 2) {
                    TextField("What this remark says, in a few words", text: $remarkTitle)
                        .fieldInputStyle()
                    Text("Required by the protocol, and carved on chain. This is what the thread shows.")
                        .font(.caption2)
                        .foregroundStyle(.tertiary)
                }
            }

            LabeledField(String(localized: "Summary")) {
                VStack(alignment: .leading, spacing: 2) {
                    TextField("Optional — a line under the title", text: $remarkNote, axis: .vertical)
                        .lineLimit(1...3)
                        .fieldInputStyle()
                    Text("Also carved on chain, so a thread can show it without fetching anything.")
                        .font(.caption2)
                        .foregroundStyle(.tertiary)
                }
            }

            DisclosureGroup("The remark itself — optional, stored on DISK, not on the chain") {
                TextEditor(text: $remarkBody)
                    .font(.callout)
                    .fieldEditorStyle(minHeight: 90, maxHeight: 90)
                    .padding(.top, 4)
            }
            .font(.caption)

            HStack {
                Text(remarkRemaining >= 0
                     ? "\(remarkRemaining) bytes left in the carve"
                     : "\(-remarkRemaining) bytes over the limit")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(remarkRemaining >= 0 ? AnyShapeStyle(.tertiary) : AnyShapeStyle(Color.red))
                Spacer()
                Button("Publish remark") { Task { await postRemark() } }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.regular)
                    .disabled(
                        posting
                        || remarkTitle.trimmingCharacters(in: .whitespaces).isEmpty
                        || remarkRemaining < 0
                        || !session.canSign
                    )
                if posting { ProgressView().controlSize(.small) }
            }
        }
        .padding(10)
        .background(Color(NSColor.controlBackgroundColor))
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }

    private var remarkRemaining: Int {
        RemarkFeip.remainingSummaryBytes(
            title: remarkTitle,
            onId: replyTo?.id ?? targetId,
            did: remarkBody.isEmpty ? nil : String(repeating: "0", count: 64),
            summary: remarkNote
        )
    }

    // MARK: - a row

    /// The remark whose rating composer is up, if any. Identified by
    /// the remark rather than a Bool because the sheet belongs to one
    /// row of a thread, not to the thread.
    @State private var ratingTarget: Remark?

    @ViewBuilder
    private func remarkRow(_ remark: Remark, level: Int, parentTitle: String?) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            if let parentTitle {
                Text("↪ \(parentTitle)")
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
                    .lineLimit(1)
            }
            if remark.isDeleted {
                // Kept only to hold its replies in place.
                Text("(Remark deleted)")
                    .font(.caption)
                    .foregroundStyle(.tertiary)
                    .padding(.vertical, 4)
            } else {
                liveRow(remark)
            }
        }
        .padding(.leading, CGFloat(min(level, Self.maxIndent)) * 18)
    }

    @ViewBuilder
    private func liveRow(_ remark: Remark) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Button { inspectFid(remark.publisher ?? "") } label: {
                FidAvatarView(fid: remark.publisher ?? "", size: 26)
            }
            .buttonStyle(.plain)
            .help("Show this FID's details, standing and ratings")
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(remark.title ?? String(localized: "Untitled remark")).font(.callout.bold())
                    if remark.publisher == session.liveFid {
                        Text("You")
                            .font(.caption2.bold())
                            .padding(.horizontal, 5).padding(.vertical, 1)
                            .background(Capsule().fill(Color.blue.opacity(0.15)))
                            .foregroundStyle(.blue)
                    }
                    if remark.onChain == nil {
                        Text("Broadcast")
                            .font(.caption2.bold())
                            .padding(.horizontal, 5).padding(.vertical, 1)
                            .background(Capsule().fill(Color.orange.opacity(0.15)))
                            .foregroundStyle(.orange)
                    }
                    Spacer()
                    if let t = remark.birthTime ?? remark.lastTime {
                        Text(Date(timeIntervalSince1970: TimeInterval(t))
                            .formatted(date: .abbreviated, time: .shortened))
                            .font(.caption2).foregroundStyle(.tertiary)
                    }
                }
                if let summary = remark.summary, !summary.isEmpty {
                    Text(summary).font(.caption).foregroundStyle(.secondary)
                }
                HStack(spacing: 8) {
                    CopyableText(
                        display: remark.publisher.map { name($0) ?? $0.elidingMiddle(head: 6, tail: 6) } ?? "—",
                        copy: remark.publisher ?? "",
                        font: .system(.caption2, design: .monospaced)
                    )
                    .foregroundStyle(.tertiary)
                    if remark.did != nil {
                        Text("has a longer text")
                            .font(.caption2)
                            .foregroundStyle(.tertiary)
                    }
                    // A reply names the remark by its txid, so it waits
                    // for the remark to be on chain.
                    if canReply(remark) {
                        Button("Reply") {
                            replyTo = remark
                            showRemarkComposer = true
                        }
                        .font(.caption2)
                        .buttonStyle(.link)
                    }
                    if remark.canDelete(as: session.liveFid) && session.canSign {
                        Button("Delete", role: .destructive) {
                            Task { await deleteRemark(remark) }
                        }
                        .font(.caption2)
                        .buttonStyle(.link)
                    }
                    // A remark carries its own tRate like any other
                    // published record — FEIP22 defines the same rate
                    // op as Text does, and the publisher is barred from
                    // using it on their own.
                    if canRate(remark) {
                        Button("Rate") { ratingTarget = remark }
                            .font(.caption2)
                            .buttonStyle(.link)
                    }
                    if let rate = remark.tRate {
                        Text(String(format: "★ %.1f", rate))
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.orange)
                            .help("CDD-weighted over \(remark.tCdd ?? 0) coin-days")
                    }
                }
            }
        }
        .padding(.vertical, 4)
    }

    private func canReply(_ remark: Remark) -> Bool {
        !remark.id.isEmpty && remark.onChain != nil && !remark.isDeleted && session.canSign
    }

    /// A remark's own publisher may not rate it, an unconfirmed one
    /// has no id to name, and an identity with no key cannot sign.
    private func canRate(_ remark: Remark) -> Bool {
        !remark.id.isEmpty
            && remark.onChain != nil
            && remark.publisher != session.liveFid
            && session.canSign
    }

    // MARK: - reading

    private func reload() async {
        await loadRemarks()
        if showWholeThread { await loadThread(fresh: true) }
    }

    private func loadRemarks() async {
        loadingRemarks = true
        defer { loadingRemarks = false }
        do {
            let page = try await session.publish.fetchRemarks(on: targetId)
            _ = try? session.remarks.mergeChainRows(page.rows)
            remarks = page.rows + unconfirmed(in: (try? session.remarks.all(on: targetId)) ?? [], besides: page.rows)
            remarkError = nil
        } catch {
            // The cached thread is better than none, and says so by
            // being there next to the error.
            remarks = (try? session.remarks.all(on: targetId)) ?? []
            remarkError = String(describing: error)
        }
        threadCount = try? await session.publish
            .fetchRemarkThread(root: targetId, deleted: false, size: 1).total
    }

    private func loadThread(fresh: Bool) async {
        guard !loadingThread else { return }
        loadingThread = true
        defer { loadingThread = false }
        do {
            let page = try await session.publish.fetchRemarkThread(
                root: targetId, after: fresh ? nil : threadLast, size: Self.threadPage)
            _ = try? session.remarks.mergeChainRows(page.rows)
            var rows = fresh ? [] : thread.filter { $0.onChain != nil }
            let have = Set(rows.map(\.id))
            rows += page.rows.filter { !have.contains($0.id) }
            thread = rows + unconfirmed(in: (try? session.remarks.thread(root: targetId)) ?? [], besides: rows)
            threadLast = page.last
            threadHasMore = page.rows.count >= Self.threadPage
            remarkError = nil
        } catch {
            if thread.isEmpty { thread = (try? session.remarks.thread(root: targetId)) ?? [] }
            remarkError = String(describing: error)
        }
    }

    /// This identity's broadcast remarks among `cached` that the index
    /// has not returned yet.
    private func unconfirmed(in cached: [Remark], besides indexed: [Remark]) -> [Remark] {
        let ids = Set(indexed.map(\.id))
        return cached.filter { $0.onChain == nil && !ids.contains($0.id) }
    }

    // MARK: - writing

    private func postRemark() async {
        posting = true
        defer { posting = false }
        do {
            var did: String?
            if !remarkBody.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                did = try await session.publishBody.store(remarkBody, name: "\(remarkTitle).txt")
            }
            let parent = replyTo
            let remark = try await session.carveRemarkPublishOnChain(
                title: remarkTitle,
                onId: parent?.id ?? targetId,
                rootId: targetId,
                did: did,
                summary: remarkNote.isEmpty ? nil : remarkNote
            )
            if parent == nil { remarks.append(remark) }
            thread.append(remark)
            threadCount = (threadCount ?? 0) + 1
            remarkTitle = ""
            remarkNote = ""
            remarkBody = ""
            showRemarkComposer = false
            replyTo = nil
            remarkError = nil
            actionNote = String(localized: "Remark carved — tx \(remark.id.elidingMiddle(head: 8, tail: 8)).")
            // A reply shows where it belongs: in the whole thread.
            if parent != nil && !showWholeThread {
                showWholeThread = true
                await loadThread(fresh: true)
            }
        } catch {
            remarkError = String(describing: error)
        }
    }

    private func deleteRemark(_ remark: Remark) async {
        do {
            let txid = try await session.carveRemarkDeleteOnChain(remarkIds: [remark.id])
            actionNote = String(localized: "Remark deleted — tx \(txid.elidingMiddle(head: 8, tail: 8)).")
            remarks.removeAll { $0.id == remark.id }
            // In the thread it stays, as a placeholder while it has replies.
            if let i = thread.firstIndex(where: { $0.id == remark.id }) { thread[i].deleted = true }
            if let n = threadCount, n > 0 { threadCount = n - 1 }
        } catch {
            remarkError = String(describing: error)
        }
    }
}
