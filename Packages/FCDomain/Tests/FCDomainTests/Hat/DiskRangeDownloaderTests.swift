import XCTest
import FCCore
import FCTransport
@testable import FCDomain

/// The piece loop of resumable DISK downloads against a fake server:
/// resuming, retries, old servers that ignore the range, wrong bytes.
/// Same cases as `DiskRangeDownloaderTest` in FC-AJDK / FC-JDK.
final class DiskRangeDownloaderTests: XCTestCase {

    private static let piece: Int64 = 1000
    private var dir: URL!
    private var content = Data()
    private var did = ""
    private var out: URL!
    private var part: URL!

    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("drd-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        content = Self.bytes(4500, seed: 7) // 4 full pieces and a short one
        did = Self.did(content)
        out = dir.appendingPathComponent("out")
        part = dir.appendingPathComponent("parts/\(did).part")
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: dir)
    }

    static func bytes(_ n: Int, seed: UInt64) -> Data {
        var state = seed
        return Data((0..<n).map { _ in
            state = state &* 6364136223846793005 &+ 1442695040888963407
            return UInt8(truncatingIfNeeded: state >> 33)
        })
    }

    static func did(_ data: Data) -> String {
        Hex.encode(Hash.doubleSha256(data)).lowercased()
    }

    /// A fake DISK server holding `data`; `ranged = false` acts like a
    /// server from before ranges.
    final class FakeServer: @unchecked Sendable {
        let data: Data
        let dir: URL
        var ranged = true
        var reportSize = true
        /// Fail these calls (0-based) with the given code.
        var failures: [Int: Int] = [:]
        /// Shorten the piece at this offset by 10 bytes.
        var shortAt: Int64?
        /// Run before answering call n (e.g. to cancel).
        var onCall: ((Int) -> Void)?
        private(set) var calls: [(offset: Int64, length: Int64)] = []
        private let lock = NSLock()

        init(_ data: Data, dir: URL) {
            self.data = data
            self.dir = dir
        }

        var fetcher: DiskRangeDownloader.PieceFetcher {
            { [self] offset, length, progress in try self.fetch(offset, length, progress) }
        }

        func fetch(_ offset: Int64, _ length: Int64, _ progress: (@Sendable (Int64) -> Void)?) throws
            -> DiskRangeDownloader.Piece {
            lock.lock()
            let n = calls.count
            calls.append((offset, length))
            lock.unlock()
            onCall?(n)
            if let code = failures[n] { return .init(code: code, message: "fail \(code)") }
            var body: Data
            if !ranged {
                body = data
            } else {
                if offset >= Int64(data.count) { return .init(code: 400, message: "bad range") }
                let want = offset == shortAt ? length - 10 : length
                let end = min(Int64(data.count), offset + want)
                body = data.subdata(in: Int(offset)..<Int(end))
            }
            let url = dir.appendingPathComponent("piece-\(UUID().uuidString)")
            try body.write(to: url)
            progress?(Int64(body.count))
            return .init(code: 0, meta: DiskItem(id: nil, size: reportSize ? Int64(data.count) : nil), data: url)
        }
    }

    private func downloader() -> DiskRangeDownloader {
        DiskRangeDownloader(pieceBytes: Self.piece, retryDelayMs: 1)
    }

    private func server(_ data: Data? = nil) -> FakeServer {
        FakeServer(data ?? content, dir: dir)
    }

    private func partLength() -> Int64 { DiskRangeDownloader.length(of: part) }

    private func downloadFails(_ s: FakeServer, did: String? = nil, part p: URL? = nil,
                               file: StaticString = #filePath, line: UInt = #line) async -> Error? {
        do {
            try await downloader().download(did: did ?? self.did, to: out, partURL: p ?? part, fetch: s.fetcher)
            XCTFail("expected the download to fail", file: file, line: line)
            return nil
        } catch {
            return error
        }
    }

    func testDownloadsInPiecesAndChecksTheHash() async throws {
        let s = server()
        let progress = ProgressLog()
        try await downloader().download(did: did, to: out, partURL: part,
                                        progress: { progress.add($0) }, fetch: s.fetcher)
        XCTAssertEqual(try Data(contentsOf: out), content)
        XCTAssertFalse(FileManager.default.fileExists(atPath: part.path), "the part file became the output")
        XCTAssertEqual(s.calls.count, 5)
        XCTAssertEqual(s.calls[4].offset, 4000)
        XCTAssertEqual(s.calls[4].length, 500, "the last piece asks for only what is left")
        XCTAssertEqual(progress.last, 4500, "progress counts the whole file")
    }

    func testResumesWhereTheLastAttemptStopped() async throws {
        let s = server()
        s.failures = [2: 408, 3: 408, 4: 408] // piece 2 times out three times in a row
        let e = await downloadFails(s)
        XCTAssertTrue("\(e!)".contains("408"), "\(e!)")
        XCTAssertEqual(partLength(), 2000, "the part file is kept")
        XCTAssertFalse(FileManager.default.fileExists(atPath: out.path))

        let next = server() // e.g. another server holding the same DID
        let progress = ProgressLog()
        try await downloader().download(did: did, to: out, partURL: part,
                                        progress: { progress.add($0) }, fetch: next.fetcher)
        XCTAssertEqual(next.calls.first?.offset, 2000, "resumed at the part file's end")
        XCTAssertEqual(next.calls.count, 3)
        XCTAssertGreaterThan(progress.first ?? 0, 2000, "progress starts from what was already held")
        XCTAssertEqual(try Data(contentsOf: out), content)
    }

    func testRetriesATimedOutPieceQuietly() async throws {
        let s = server()
        s.failures = [1: 408, 2: 503]
        try await downloader().download(did: did, to: out, partURL: part, fetch: s.fetcher)
        XCTAssertEqual(try Data(contentsOf: out), content)
        XCTAssertEqual(s.calls[3].offset, 1000, "the same piece again after two failures")
    }

    func testDoesNotRetryARefusal() async throws {
        let s = server()
        s.failures = [1: 402]
        let e = await downloadFails(s)
        XCTAssertEqual(s.calls.count, 2, "payment required is not retried")
        XCTAssertEqual(partLength(), 1000)
        XCTAssertTrue("\(e!)".contains("402"), "\(e!)")
    }

    func testNoNetworkIsNotRetried() async throws {
        let s = server()
        s.failures = [1: DiskRangeDownloader.networkDown]
        _ = await downloadFails(s)
        XCTAssertEqual(s.calls.count, 2, "a request into no network only waits to be delivered later")
        XCTAssertEqual(partLength(), 1000, "the part file is kept for the next attempt")
    }

    func testAnOldServerSendsTheWholeFileFromTheStart() async throws {
        let s = server()
        s.ranged = false
        s.reportSize = false
        try await downloader().download(did: did, to: out, partURL: part, fetch: s.fetcher)
        XCTAssertEqual(s.calls.count, 1)
        XCTAssertEqual(try Data(contentsOf: out), content)
    }

    func testAnOldServerIgnoringTheRangeOnResumeStillGivesTheFile() async throws {
        for reportSize in [true, false] {
            try FileManager.default.createDirectory(at: part.deletingLastPathComponent(),
                                                    withIntermediateDirectories: true)
            try content.prefix(2000).write(to: part)
            let old = server()
            old.ranged = false
            old.reportSize = reportSize
            try await downloader().download(did: did, to: out, partURL: part, fetch: old.fetcher)
            XCTAssertEqual(old.calls.count, 1, "one whole-file reply, not appended (reportSize=\(reportSize))")
            XCTAssertEqual(try Data(contentsOf: out), content)
        }
    }

    func testWrongBytesAreDiscardedNotKept() async throws {
        var other = content
        other[3000] ^= 1 // a server with corrupted bytes in piece 3
        let e = await downloadFails(server(other))
        XCTAssertFalse(FileManager.default.fileExists(atPath: part.path), "a part that fails the hash check is thrown away")
        XCTAssertFalse(FileManager.default.fileExists(atPath: out.path))
        XCTAssertTrue("\(e!)".contains("do not match"), "\(e!)")
        try await downloader().download(did: did, to: out, partURL: part, fetch: server().fetcher)
        XCTAssertEqual(try Data(contentsOf: out), content)
    }

    func testAPieceOfTheWrongSizeKeepsThePiecesBeforeIt() async throws {
        let s = server()
        s.shortAt = 1000
        let e = await downloadFails(s)
        XCTAssertTrue("\(e!)".contains("expected"), "\(e!)")
        XCTAssertEqual(partLength(), 1000, "only the bad piece is dropped")
        let good = server()
        try await downloader().download(did: did, to: out, partURL: part, fetch: good.fetcher)
        XCTAssertEqual(good.calls.first?.offset, 1000)
        XCTAssertEqual(try Data(contentsOf: out), content)
    }

    func testARejectedRangeOnResumeStartsOver() async throws {
        try FileManager.default.createDirectory(at: part.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(count: 5000).write(to: part) // longer than the server's copy: it answers 400
        _ = await downloadFails(server())
        XCTAssertFalse(FileManager.default.fileExists(atPath: part.path))
        try await downloader().download(did: did, to: out, partURL: part, fetch: server().fetcher)
        XCTAssertEqual(try Data(contentsOf: out), content)
    }

    func testAPartThatAlreadyHoldsTheWholeFileIsFinished() async throws {
        try FileManager.default.createDirectory(at: part.deletingLastPathComponent(), withIntermediateDirectories: true)
        try content.write(to: part)
        let s = server()
        let item = try await downloader().download(did: did, to: out, partURL: part, fetch: s.fetcher)
        XCTAssertEqual(s.calls.count, 1, "nothing downloaded again")
        XCTAssertEqual(item.size, 4500)
        XCTAssertEqual(try Data(contentsOf: out), content)
        XCTAssertFalse(FileManager.default.fileExists(atPath: part.path))
    }

    func testAFullLengthPartWithWrongBytesIsDiscarded() async throws {
        var wrong = content
        wrong[10] ^= 1
        try FileManager.default.createDirectory(at: part.deletingLastPathComponent(), withIntermediateDirectories: true)
        try wrong.write(to: part)
        _ = await downloadFails(server())
        XCTAssertFalse(FileManager.default.fileExists(atPath: part.path))
        try await downloader().download(did: did, to: out, partURL: part, fetch: server().fetcher)
        XCTAssertEqual(try Data(contentsOf: out), content)
    }

    func testARangedServerThatReportsNoSizeIsNotTakenForTheWholeFile() async throws {
        let s = server()
        s.reportSize = false // honours the range but leaves the size out
        let e = await downloadFails(s)
        XCTAssertTrue("\(e!)".contains("no file size"), "\(e!)")
        XCTAssertEqual(s.calls.count, 1, "stops instead of looping")
        XCTAssertFalse(FileManager.default.fileExists(atPath: out.path))
    }

    func testAnOldServerWithAFileOfExactlyOnePiece() async throws {
        let one = content.prefix(Int(Self.piece))
        let oneDid = Self.did(Data(one))
        let s = server(Data(one))
        s.ranged = false
        s.reportSize = false
        try await downloader().download(did: oneDid, to: out,
                                        partURL: dir.appendingPathComponent("parts/\(oneDid).part"),
                                        fetch: s.fetcher)
        XCTAssertEqual(try Data(contentsOf: out), Data(one))
    }

    func testCancellingStopsTheDownloadAndKeepsThePart() async throws {
        let s = server()
        let task = Task { [did, out, part] in
            try await DiskRangeDownloader(pieceBytes: Self.piece, retryDelayMs: 50)
                .download(did: did, to: out!, partURL: part!, fetch: s.fetcher)
        }
        s.onCall = { n in if n == 2 { task.cancel() } }
        do {
            _ = try await task.value
            XCTFail("cancelled")
        } catch {
            XCTAssertTrue(error is CancellationError, "\(error)")
        }
        XCTAssertGreaterThanOrEqual(partLength(), 2000, "the part is kept")
        XCTAssertFalse(FileManager.default.fileExists(atPath: out.path))
    }

    func testTheDidGateIsReleasedAfterEachDownload() async throws {
        let own = Self.bytes(3000, seed: UInt64(Date().timeIntervalSince1970))
        let ownDid = Self.did(own)
        let ownPart = dir.appendingPathComponent("parts/\(ownDid).part")
        let before = await DidGate.shared.activeCount
        try await downloader().download(did: ownDid, to: out, partURL: ownPart, fetch: server(own).fetcher)
        let afterSuccess = await DidGate.shared.activeCount
        XCTAssertEqual(afterSuccess, before)
        let failing = server(own)
        failing.failures = [0: 402]
        _ = await downloadFails(failing, did: ownDid, part: ownPart)
        let afterFailure = await DidGate.shared.activeCount
        XCTAssertEqual(afterFailure, before)
    }

    func testOldPartsAreSwept() throws {
        let partsDir = dir.appendingPathComponent("sweep")
        try FileManager.default.createDirectory(at: partsDir, withIntermediateDirectories: true)
        let old = partsDir.appendingPathComponent("old.part")
        let fresh = partsDir.appendingPathComponent("fresh.part")
        try Data([1]).write(to: old)
        try Data([2]).write(to: fresh)
        try FileManager.default.setAttributes(
            [.modificationDate: Date(timeIntervalSinceNow: -8 * 24 * 3600)], ofItemAtPath: old.path)
        DiskRangeDownloader.sweepParts(in: partsDir)
        XCTAssertFalse(FileManager.default.fileExists(atPath: old.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: fresh.path))
    }

    func testNetworkDownIsRecognised() {
        XCTAssertTrue(DiskRangeDownloader.isNetworkDown(
            FapiClient.Failure.underlying(FudpClient.Failure.transportClosed)))
        XCTAssertTrue(DiskRangeDownloader.isNetworkDown(NSError(domain: NSPOSIXErrorDomain, code: Int(ENETUNREACH))))
        XCTAssertFalse(DiskRangeDownloader.isNetworkDown(FapiClient.Failure.underlying(FudpClient.Failure.timeout)),
                       "a timeout is retried, not taken for no network")
    }
}

private final class ProgressLog: @unchecked Sendable {
    private let lock = NSLock()
    private var values: [Int64] = []
    func add(_ v: Int64) { lock.lock(); values.append(v); lock.unlock() }
    var first: Int64? { lock.lock(); defer { lock.unlock() }; return values.first }
    var last: Int64? { lock.lock(); defer { lock.unlock() }; return values.last }
}
