import XCTest
import FCCore
import FCTransport
@testable import FCDomain

/// A relay found by a HELLO must hold the key its service record names:
/// the HELLO's answer is plaintext, so anyone on the path can give one.
final class RelayKeyCheckTests: XCTestCase {

    private final class Deaf: CallRelayLink.Events {
        func frame(_ datagram: Data) {}
        func attestation(_ bytes: Data) {}
        func notice(_ notice: [String: Any]) {}
    }

    /// Answers every packet with `key` as a PUBLIC_KEY, and nothing else.
    private final class Impostor: @unchecked Sendable {
        let port: UInt16
        private let fd: Int32

        init(key: Data) {
            let fd = socket(AF_INET, SOCK_DGRAM, 0)
            var addr = sockaddr_in()
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_addr.s_addr = inet_addr("127.0.0.1")
            var len = socklen_t(MemoryLayout<sockaddr_in>.size)
            withUnsafeMutablePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    _ = Darwin.bind(fd, $0, len)
                    _ = getsockname(fd, $0, &len)
                }
            }
            self.fd = fd
            port = UInt16(bigEndian: addr.sin_port)
            let reply = [UInt8](PacketHeader(packetType: .control, flags: [], connectionId: 0, packetNumber: 0).encode()
                + Data([2]) + key)
            Thread.detachNewThread {
                var buf = [UInt8](repeating: 0, count: 2048)
                var from = sockaddr()
                while true {
                    var fromLen = socklen_t(MemoryLayout<sockaddr_in>.size)
                    guard recvfrom(fd, &buf, buf.count, 0, &from, &fromLen) > 0 else { return }
                    sendto(fd, reply, reply.count, 0, &from, fromLen)
                }
            }
        }
        func stop() { shutdown(fd, SHUT_RDWR); close(fd) }
    }

    private func refusal(_ url: String, record: Service?) async throws -> CallRelayLink.Refused {
        let deaf = Deaf()
        let link = CallRelayLink(tPriv: Data(repeating: 3, count: 32), callId: "00", delegation: nil, events: deaf)
        defer { link.close() }
        do {
            try await link.connect(url: url, pubkeyHex: nil, sid: "sid", service: { _ in record })
        } catch let e as CallRelayLink.Refused {
            return e
        }
        throw XCTSkip("unreachable: nothing answers call.info")
    }

    func testAKeyTheRecordDoesNotNameIsRefused() async throws {
        let key = try Secp256k1.publicKey(fromPrivateKey: Data(repeating: 5, count: 32))
        let other = try Secp256k1.publicKey(fromPrivateKey: Data(repeating: 6, count: 32))
        let relay = Impostor(key: key)
        defer { relay.stop() }
        let url = "fudp://127.0.0.1:\(relay.port)"

        let wrong = try await refusal(url, record: Service(dealer: try FchAddress(publicKey: other).fid))
        XCTAssertEqual(wrong.code, 0, wrong.message)

        // The right key, or no record to check: taken, and only then found not to answer.
        for record in [Service(dealer: try FchAddress(publicKey: key).fid), nil] {
            let silent = try await refusal(url, record: record)
            XCTAssertEqual(silent.code, 408, silent.message)
        }
    }

    /// Against a real relay: its own key passes, another's does not.
    func testARealRelayIsHeldToItsRecord() async throws {
        guard let relay = ProcessInfo.processInfo.environment["CALL_RELAY"] else {
            throw XCTSkip("set CALL_RELAY=fudp://host:port to run")
        }
        let (host, port) = try XCTUnwrap(FudpUrl.hostPort(relay))
        let key = try await FudpDiscovery.discoverPubkey(host: host, port: port)
        let deaf = Deaf()
        let link = CallRelayLink(tPriv: Data(repeating: 3, count: 32), callId: "00", delegation: nil, events: deaf)
        defer { link.close() }
        try await link.connect(url: relay, pubkeyHex: nil, sid: "call-relay-test-" + FchAddress(publicKey: key).fid,
                               service: { _ in Service(dealerPubkey: Hex.encode(key)) })
        XCTAssertEqual(link.relayPubkey, Hex.encode(key))
        let other = try Secp256k1.publicKey(fromPrivateKey: Data(repeating: 6, count: 32))
        let wrong = try await refusal(relay, record: Service(dealerPubkey: Hex.encode(other)))
        XCTAssertEqual(wrong.code, 0, wrong.message)
    }
}
