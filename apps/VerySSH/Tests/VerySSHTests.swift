import CryptoKit
import VeryPass
import XCTest
@testable import VerySSH

final class VerySSHTests: XCTestCase {
    func testOpenSSHPublicKeyWireFormat() {
        let key = Curve25519.Signing.PrivateKey()
        let line = SSHKeyStore.openSSHPublicKey(for: key.publicKey, comment: "test@ios")
        let parts = line.split(separator: " ")
        XCTAssertEqual(parts.count, 3)
        XCTAssertEqual(parts[0], "ssh-ed25519")
        XCTAssertEqual(parts[2], "test@ios")
        let wire = Data(base64Encoded: String(parts[1]))
        XCTAssertNotNil(wire)
        // 4 + 11 ("ssh-ed25519") + 4 + 32 (raw pubkey) = 51 bytes
        XCTAssertEqual(wire?.count, 51)
    }

    func testTunnelCandidatesPrioritizeDirectAndDomesticAliRelay() {
        let backup = VeryPassRelayEndpoint(
            name: "backup", host: "relay.vlink", port: 17021,
            relayID: String(repeating: "c", count: 64), entryRoute: "home/mobile/entry"
        )
        let primary = VeryPassRelayEndpoint(
            name: "primary", host: "203.0.113.10", port: 17021,
            relayID: String(repeating: "a", count: 64), entryRoute: "home/mobile/entry"
        )
        let profile = SSHHostProfile(
            name: "Home NAS",
            username: "admin",
            transportMode: .veryLinkGateway,
            gatewayID: String(repeating: "b", count: 64),
            serviceName: "home/admin/ssh",
            directHost: "2001:db8::1",
            directPort: 17033,
            extraRelays: [backup, primary]
        )
        let candidates = VeryLinkTunnelBridge.buildCandidates(for: profile)
        XCTAssertEqual(candidates.count, 3)
        XCTAssertFalse(candidates[0].isRelay)
        XCTAssertTrue(candidates[1].label.contains("primary"))
        XCTAssertTrue(candidates[2].label.contains("backup"))
    }

    func testTerminalCtrlKeyMapper() {
        XCTAssertEqual(TerminalKeyMapper.ctrlByte(for: "c"), 0x03)
        XCTAssertEqual(TerminalKeyMapper.ctrlByte(for: "C"), 0x03)
        XCTAssertEqual(TerminalKeyMapper.ctrlByte(for: "d"), 0x04)
        XCTAssertEqual(TerminalKeyMapper.ctrlByte(for: "l"), 0x0C)
        XCTAssertEqual(TerminalKeyMapper.applyCtrlModifier(to: Data("c".utf8)), Data([0x03]))
        XCTAssertEqual(TerminalKeyMapper.arrowUp, Data([0x1B, 0x5B, 0x41]))
    }

    func testHostProfileCodableRoundTrip() throws {
        let original = SSHHostProfile(
            name: "NAS",
            username: "admin",
            transportMode: .veryLinkRelay,
            authMode: .ed25519Key,
            gatewayID: String(repeating: "1", count: 64),
            serviceName: "home/admin/ssh",
            relayHost: "203.0.113.10",
            relayPort: 17021,
            relayID: String(repeating: "2", count: 64),
            entryRoute: "home/mobile/entry"
        )
        let encoded = try JSONEncoder().encode(original)
        let decoded = try JSONDecoder().decode(SSHHostProfile.self, from: encoded)
        XCTAssertEqual(decoded, original)
    }
}
