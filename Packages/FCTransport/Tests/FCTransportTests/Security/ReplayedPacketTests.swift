import XCTest
import Security
import FCCore
@testable import FCTransport

/// What a recorded or out-of-date packet may do to a live client:
/// nothing (FUDP1 §Path migration, FUDP4 §Replay protection). The peer
/// is driven by hand, so each test controls the connection id, packet
/// number, timestamp and epoch of every packet.
final class ReplayedPacketTests: XCTestCase {

    private final class Pipe: DatagramTransport, @unchecked Sendable {
        let datagrams: AsyncStream<FudpConnection.Datagram>
        private let continuation: AsyncStream<FudpConnection.Datagram>.Continuation
        private let lock = NSLock()
        private var _sent: [Data] = []
        var sent: [Data] { lock.withLock { _sent } }

        init() {
            var captured: AsyncStream<FudpConnection.Datagram>.Continuation!
            datagrams = AsyncStream { captured = $0 }
            continuation = captured
        }
        func send(_ data: Data) async throws { lock.withLock { _sent.append(data) } }
        func inject(_ data: Data) { continuation.yield(.init(data: data)) }
        func close() { continuation.finish() }
    }

    private let clientPriv = Data(repeating: 0x11, count: 32)
    private let peerPriv = Data(repeating: 0x22, count: 32)
    private var pipe: Pipe!
    private var client: FudpClient!

    override func setUpWithError() throws {
        pipe = Pipe()
        client = try FudpClient(
            transport: pipe, host: "127.0.0.1", port: 1,
            peerPubkey: Secp256k1.publicKey(fromPrivateKey: peerPriv), localPrivkey: clientPriv
        )
    }

    override func tearDown() { client.close() }

    private var now: Int64 { ReplayProtection.currentTimeMillis() }

    private func packet(conn: Int64, _ number: Int64, at timestamp: Int64?, epoch: Int64? = nil,
                        _ frames: [Data]) throws -> Data {
        var flags: PacketHeader.Flags = []
        if timestamp != nil { flags.insert(.hasTimestamp) }
        if epoch != nil { flags.insert(.hasEpoch) }
        let aad = PacketHeader(packetType: .data, flags: flags, connectionId: conn, packetNumber: number).encode()
        let plaintext = FudpPayload.assemble(
            includeTimestamp: timestamp != nil, timestamp: timestamp ?? 0,
            includeEpoch: epoch != nil, sessionEpoch: epoch ?? 0, frameBytes: frames)
        return aad + (try AsyTwoWay.seal(
            plaintext: plaintext, aad: aad,
            peerPubkey: Secp256k1.publicKey(fromPrivateKey: clientPriv),
            localPrivkey: peerPriv, localPubkey: Secp256k1.publicKey(fromPrivateKey: peerPriv),
            iv: DatagramTestSupport.randomBytes(AsyTwoWay.ivLength)))
    }

    private func notify(_ stream: UInt64) -> Data {
        let message = AppMessageCodec.encode(AppMessageEnvelope(
            type: .notify, messageId: Int64(stream) + 1, payload: Data([1, 0, 0, 0, 0])))
        return StreamFrame(streamId: stream, offset: 0, data: message, fin: true).encode()
    }

    private func close(code: UInt8 = 0) -> Data { Data([0x02, code, 0x00]) }

    /// Inject and wait until the client has worked through its queue.
    private func deliver(_ packets: Data...) async {
        packets.forEach(pipe.inject)
        await QuietClock.sleep(milliseconds: 150)
    }

    func testAReplayFromAnEarlierConnectionDoesNotTakeOver() async throws {
        let old = try packet(conn: 100, 0, at: now, epoch: 7, [notify(1)])
        await deliver(old)
        XCTAssertEqual(client.connection.remoteConnectionId, 100)

        await deliver(try packet(conn: 200, 0, at: now, epoch: 7, [notify(1)]))
        XCTAssertEqual(client.connection.remoteConnectionId, 200, "a real rebuild is followed")
        client.enableDatagrams()

        await deliver(old)
        XCTAssertEqual(client.connection.remoteConnectionId, 200)
        XCTAssertTrue(client.datagramsEnabled, "the replay reset the connection")
    }

    func testALatePacketFromAnEarlierConnectionIsDropped() async throws {
        let start = now
        await deliver(try packet(conn: 100, 0, at: start, [notify(1)]))
        let late = try packet(conn: 100, 1, at: start + 1, [notify(5)])
        await deliver(try packet(conn: 200, 0, at: start + 50, [notify(1)]))
        await deliver(late)
        XCTAssertEqual(client.connection.remoteConnectionId, 200)
    }

    func testAReplayWithAnEarlierEpochDoesNotLookLikeARestart() async throws {
        let old = try packet(conn: 100, 0, at: now, epoch: 7, [notify(1)])
        await deliver(old)
        await deliver(try packet(conn: 100, 0, at: now, epoch: 8, [notify(1)]))
        XCTAssertEqual(client.connection.peerSessionEpoch, 8, "a real restart is followed")
        client.enableDatagrams()

        await deliver(old)
        XCTAssertEqual(client.connection.peerSessionEpoch, 8)
        XCTAssertTrue(client.datagramsEnabled, "the replay reset the connection")
    }

    func testAReplayDoesNotCountAsActivity() async throws {
        let p = try packet(conn: 100, 0, at: now, [notify(1)])
        await deliver(p)
        let before = client.connection.lastActivityMs
        await deliver(p)
        XCTAssertEqual(client.connection.lastActivityMs, before)
    }

    func testAnUnstampedPacketMayOnlyAcknowledge() async throws {
        let ack = AckGenerator()
        ack.onPacketReceived(0)
        let ackFrame = try XCTUnwrap(ack.generateAckFrame(maxBytes: .max)).encode()

        // An older peer's bare ACK still acknowledges, but binds nothing.
        await deliver(try packet(conn: 100, 0, at: nil, [ackFrame]))
        XCTAssertTrue(client.connection.ourEpochConfirmed)
        XCTAssertNil(client.connection.remoteConnectionId)

        // Anything else without a timestamp could be of any age.
        await deliver(try packet(conn: 100, 1, at: nil, [notify(1)]))
        XCTAssertNil(client.connection.remoteConnectionId)

        await deliver(try packet(conn: 200, 0, at: now, [notify(1)]))
        await deliver(try packet(conn: 100, 2, at: nil, [ackFrame]))
        XCTAssertEqual(client.connection.remoteConnectionId, 200)
    }

    func testEveryPacketSentIsStamped() async throws {
        try await client.send(AppMessageEnvelope(type: .request, messageId: 9, payload: Data([1])))
        await deliver(try packet(conn: 100, 0, at: now, [notify(1)])) // elicits an ACK-only packet
        let headers = try pipe.sent.map(PacketHeader.decode)
        XCTAssertGreaterThanOrEqual(headers.count, 2)
        XCTAssertTrue(headers.allSatisfy { $0.flags.contains(.hasTimestamp) })
    }

    func testACloseFailsWaitingRequestsAtOnceAndReplayingItDoesNothing() async throws {
        await deliver(try packet(conn: 100, 0, at: now, [notify(1)]))
        let closing = try packet(conn: 100, 1, at: now, [close()])

        try await client.send(AppMessageEnvelope(type: .request, messageId: 9, payload: Data([1])))
        let started = now
        pipe.inject(closing)
        do {
            _ = try await client.receive(matching: 9, timeoutMs: 10_000)
            XCTFail("no reply was sent")
        } catch {
            XCTAssertTrue("\(error)".contains("closed the connection"), "\(error)")
        }
        XCTAssertLessThan(now - started, 3_000)
        XCTAssertEqual(client.transfer.congestion.bytesInFlight, 0)

        // The client works on, and the recorded CLOSE is spent.
        try await client.send(AppMessageEnvelope(type: .request, messageId: 10, payload: Data([1])))
        await deliver(closing)
        do {
            _ = try await client.receive(matching: 10, timeoutMs: 300)
            XCTFail("no reply was sent")
        } catch {
            XCTAssertTrue("\(error)".contains("timeout"), "\(error)")
        }
    }

    func testARestartReleasesTheCongestionWindow() async throws {
        await deliver(try packet(conn: 100, 0, at: now, [notify(1)]))
        try await client.send(AppMessageEnvelope(type: .request, messageId: 9, payload: Data(count: 5_000)))
        XCTAssertGreaterThan(client.transfer.congestion.bytesInFlight, 0)
        await deliver(try packet(conn: 200, 0, at: now, [notify(1)]))
        XCTAssertEqual(client.transfer.congestion.bytesInFlight, 0)
    }
}
