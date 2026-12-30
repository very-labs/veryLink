import XCTest
import Foundation
import Darwin
@testable import VeryPass

final class EndpointProbeTests: XCTestCase {
    func testSTUNValidationRejectsMismatchedTxidAndLength() {
        let txid: [UInt8] = Array(1...12)
        let badTxid: [UInt8] = Array(2...13)
        var ok: [UInt8] = [0x01, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42]
        ok.append(contentsOf: txid)
        XCTAssertTrue(VeryPassEndpointProbe.isValidSTUNBindingSuccess(Data(ok), expectedTxid: txid))
        XCTAssertFalse(VeryPassEndpointProbe.isValidSTUNBindingSuccess(Data(ok), expectedTxid: badTxid))

        var badLen = ok
        badLen[3] = 0x04 // claims 4 extra bytes not present
        XCTAssertFalse(VeryPassEndpointProbe.isValidSTUNBindingSuccess(Data(badLen), expectedTxid: txid))
    }

    func testInvalidHostAndPortReturnUnreachableUntrusted() async {
        let r = await VeryPassEndpointProbe.probe(host: "   ", port: 0, timeoutMS: 200)
        XCTAssertEqual(r.kind, .unreachable)
        XCTAssertFalse(r.trusted)
        XCTAssertNil(r.rttMS)
    }

    func testDetectsLocalTCPReachabilityButNeverTrusts() async throws {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        XCTAssertGreaterThanOrEqual(fd, 0)
        defer { close(fd) }

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        addr.sin_port = 0
        let bindOK = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        XCTAssertEqual(bindOK, 0)
        XCTAssertEqual(listen(fd, 4), 0)

        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(fd, $0, &len)
            }
        }
        let port = UInt16(bigEndian: addr.sin_port)

        let res = await VeryPassEndpointProbe.probe(host: "127.0.0.1", port: port, timeoutMS: 600)
        XCTAssertEqual(res.kind, .tcpReachable)
        XCTAssertEqual(res.transport, "tcp")
        XCTAssertFalse(res.trusted)
        XCTAssertNotNil(res.rttMS)
    }

    func testDetectsLocalSTUNResponderButNeverTrusts() async throws {
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        XCTAssertGreaterThanOrEqual(fd, 0)
        defer { close(fd) }

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        addr.sin_port = 0
        let bindOK = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        XCTAssertEqual(bindOK, 0)

        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(fd, $0, &len)
            }
        }
        let port = UInt16(bigEndian: addr.sin_port)

        let server = Task.detached {
            var buf = [UInt8](repeating: 0, count: 64)
            var peer = sockaddr_in()
            var plen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let n = withUnsafeMutablePointer(to: &peer) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    recvfrom(fd, &buf, buf.count, 0, $0, &plen)
                }
            }
            guard n == 20, buf[0] == 0x00, buf[1] == 0x01 else { return }
            var reply = [UInt8](repeating: 0, count: 20)
            reply[0] = 0x01; reply[1] = 0x01
            reply[2] = 0x00; reply[3] = 0x00
            reply[4] = 0x21; reply[5] = 0x12; reply[6] = 0xA4; reply[7] = 0x42
            for i in 8..<20 { reply[i] = buf[i] }
            _ = withUnsafePointer(to: &peer) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    sendto(fd, reply, reply.count, 0, $0, plen)
                }
            }
        }

        let res = await VeryPassEndpointProbe.probe(host: "127.0.0.1", port: port, timeoutMS: 800)
        server.cancel()
        XCTAssertEqual(res.kind, .stunServer)
        XCTAssertEqual(res.transport, "udp")
        XCTAssertFalse(res.trusted)
        XCTAssertNotNil(res.rttMS)
    }
}
