import CryptoKit
import Foundation
@testable import VeryLink
@testable import VeryPass
import XCTest

final class AdminTests: XCTestCase {
    func testReplyErrorMapping() {
        if case .busy = VeryPassAdminClient.mapReplyError("BUSY") {} else {
            XCTFail("expected .busy")
        }
        if case .denied = VeryPassAdminClient.mapReplyError("DENIED") {} else {
            XCTFail("expected .denied")
        }
        if case .unexpectedReply(let s) = VeryPassAdminClient.mapReplyError("ERR_OTHER") {
            XCTAssertEqual(s, "ERR_OTHER")
        } else {
            XCTFail("expected .unexpectedReply")
        }
    }

    func testInvalidAdminInputRejectedBeforeDial() async {
        let client = VeryPassAdminClient(target: VeryPassAdminTarget(
            host: "127.0.0.1",
            port: 17033,
            gatewayID: "not-a-valid-64-hex-key",
            adminHomePath: "/tmp/nonexistent-admin-home"
        ))
        do {
            _ = try await client.listServices()
            XCTFail("expected invalidInput error")
        } catch let err as VeryPassAdminError {
            if case .invalidInput = err {} else {
                XCTFail("expected .invalidInput, got \(err)")
            }
        } catch {
            XCTFail("unexpected error type: \(error)")
        }
    }

    @MainActor
    func testBackgroundKeepAliveDefaultsClampingAndWAV() {
        let ka = VeryLinkBackgroundKeepAlive(maxDuration: 5)
        XCTAssertFalse(ka.isEnabled)
        XCTAssertEqual(ka.maxDuration, VeryLinkBackgroundKeepAlive.minDuration)
        XCTAssertFalse(ka.start())

        ka.maxDuration = 99999
        XCTAssertEqual(ka.maxDuration, VeryLinkBackgroundKeepAlive.maxAllowedDuration)

        ka.isEnabled = true
        ka.shouldKeepAlive = { false }
        XCTAssertFalse(ka.start())

        ka.shouldKeepAlive = { true }
        XCTAssertTrue(ka.start(for: 60))
        XCTAssertTrue(ka.isActive)
        XCTAssertGreaterThan(ka.remainingSeconds, 50)
        ka.stop()
        XCTAssertFalse(ka.isActive)
        XCTAssertEqual(ka.remainingSeconds, 0)

        let wav = VeryLinkBackgroundKeepAlive.makeSilentWAVData(durationSeconds: 1, sampleRate: 8000)
        XCTAssertEqual(wav.count, 16044)
        XCTAssertEqual(String(decoding: wav.prefix(4), as: UTF8.self), "RIFF")
        XCTAssertEqual(String(decoding: wav[8..<12], as: UTF8.self), "WAVE")
    }

    func testAdminVaultSealUnsealAndTamperRejection() throws {
        let key = SymmetricKey(size: .bits256)
        let wrongKey = SymmetricKey(size: .bits256)
        let idBytes = Data("mock-x25519-admin-identity-key".utf8)
        let peerBytes = Data("mock-gateway-peer-record".utf8)

        let sealed = try VeryPassAdminVault.sealBundle(identity: idBytes, peers: peerBytes, using: key)
        XCTAssertNotEqual(sealed, idBytes)

        let (outID, outPeers) = try VeryPassAdminVault.unsealBundle(sealed, using: key)
        XCTAssertEqual(outID, idBytes)
        XCTAssertEqual(outPeers, peerBytes)

        XCTAssertThrowsError(try VeryPassAdminVault.unsealBundle(sealed, using: wrongKey))

        var tampered = sealed
        tampered[tampered.count - 1] ^= 0xFF
        XCTAssertThrowsError(try VeryPassAdminVault.unsealBundle(tampered, using: key))
    }

    func testLANBeaconAndFirstTimeManagerClaimPolicy() throws {
        let validID = String(repeating: "a", count: 64)
        let unclaimed = VeryPassLANBeacon(host: "192.168.1.10", port: 17033, gatewayID: validID, claimed: false, label: "NAS")
        let wire = try unclaimed.encode()
        let decoded = try VeryPassLANBeacon.decode(wire)
        XCTAssertEqual(decoded, unclaimed)
        XCTAssertTrue(VeryPassManagerBootstrap.canClaim(decoded))
        XCTAssertTrue(VeryPassManagerBootstrap.validateClaimPIN("482910"))
        XCTAssertFalse(VeryPassManagerBootstrap.validateClaimPIN("12ab"))

        // Already claimed gateway -> must reject claim
        let claimed = VeryPassLANBeacon(host: "192.168.1.10", port: 17033, gatewayID: validID, claimed: true)
        XCTAssertFalse(VeryPassManagerBootstrap.canClaim(claimed))

        // Public IP or Fake-IP (198.18.0.1) -> must reject encoding & claiming
        let fakeBeacon = VeryPassLANBeacon(host: "198.18.0.1", port: 17033, gatewayID: validID, claimed: false)
        XCTAssertThrowsError(try fakeBeacon.encode())
        XCTAssertFalse(VeryPassManagerBootstrap.canClaim(fakeBeacon))

        let publicBeacon = VeryPassLANBeacon(host: "203.0.113.10", port: 17033, gatewayID: validID, claimed: false)
        XCTAssertThrowsError(try publicBeacon.encode())
        XCTAssertFalse(VeryPassManagerBootstrap.canClaim(publicBeacon))
    }

    func testGatewayProfileSyncAndAwayFromHomeRouteOrder() throws {
        let gwID = String(repeating: "b", count: 64)
        let laID = String(repeating: "c", count: 64)
        let relay_bID = String(repeating: "d", count: 64)
        let json = """
        {
          "gateway_id": "\(gwID)",
          "label": "NAS-vlinkd",
          "lan_host": "192.168.1.10",
          "lan_port": 17033,
          "relays": [
            {"name": "la", "host": "relay-primary.example.net", "port": 17011, "relay_id": "\(laID)", "entry_route": "home/router/entry"},
            {"name": "relay_b", "host": "example-relay_b.duckdns.org", "port": 17021, "relay_id": "\(relay_bID)", "entry_route": "home/mobile/entry"}
          ]
        }
        """
        let profile = try VeryPassGatewayProfile.parseSyncedJSON(Data(json.utf8))
        XCTAssertEqual(profile.relays.count, 2)

        // On home Wi-Fi: LAN -> default reg.vlink tunnel -> LA & EdgeRelay-B relays
        let homeRoutes = profile.orderedRoutes(preferLAN: true)
        XCTAssertEqual(homeRoutes.count, 4)
        if case .lan(let h, let p) = homeRoutes[0] {
            XCTAssertEqual(h, "192.168.1.10")
            XCTAssertEqual(p, 17033)
        } else {
            XCTFail("expected LAN route first at home")
        }
        if case .tunnel(let th, let tp) = homeRoutes[1] {
            XCTAssertEqual(th, "reg.vlink")
            XCTAssertEqual(tp, 17033)
        } else {
            XCTFail("expected default reg.vlink tunnel second")
        }

        // Away on 5G: skip LAN, try reg.vlink tunnel first, then synced relays
        let awayRoutes = profile.orderedRoutes(preferLAN: false)
        XCTAssertEqual(awayRoutes.count, 3)
        if case .tunnel(let th, _) = awayRoutes[0] {
            XCTAssertEqual(th, "reg.vlink")
        } else {
            XCTFail("expected tunnel route first when away")
        }
        if case .relay(let r) = awayRoutes[1] {
            XCTAssertEqual(r.name, "la")
        } else {
            XCTFail("expected relay route after tunnel when away")
        }
    }

    func testEnsureLocalAdminIdentityCreatesValidKeyAndPeers() async throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("vp-init-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: tmp) }
        let gwID = String(repeating: "e", count: 64)
        let pub = try VeryPassAdminClient.ensureLocalAdminIdentity(homePath: tmp.path, gatewayID: gwID)
        XCTAssertEqual(pub.count, 64)
        let peers = try String(contentsOf: tmp.appendingPathComponent("peers"), encoding: .utf8)
        XCTAssertTrue(peers.hasPrefix("vlink-peers/1\n"))
        XCTAssertTrue(peers.contains(gwID))

        // Malformed host characters must still be rejected as invalidInput
        let badClient = VeryPassAdminClient(target: VeryPassAdminTarget(
            host: "bad host!@#", port: 17033, gatewayID: gwID, adminHomePath: tmp.path
        ))
        do {
            _ = try await badClient.listServices()
            XCTFail("expected invalidInput for malformed hostname")
        } catch let err as VeryPassAdminError {
            if case .invalidInput = err {} else { XCTFail("expected invalidInput, got \(err)") }
        }
    }

    func testAccessMatrixAggregationAndDiff() {
        let pub = String(repeating: "1", count: 64)
        let devA = String(repeating: "a", count: 64)
        let devB = String(repeating: "b", count: 64)
        let svcs = [
            VeryPassServiceInfo(service: "home/media/stream", publisher: pub),
            VeryPassServiceInfo(service: "home/media/music", publisher: pub),
        ]
        let matrix = VeryPassAccessMatrix(
            services: svcs,
            grantsByService: [
                "home/media/stream": [VeryPassGrant(device: devA, grantor: pub), VeryPassGrant(device: devB, grantor: pub)],
                "home/media/music": [VeryPassGrant(device: devA, grantor: pub)],
            ],
            deviceLabels: [devA: "Phone-A", devB: "Phone-B"]
        )
        XCTAssertTrue(matrix.hasAccess(deviceKey: devA, service: "home/media/music"))
        XCTAssertFalse(matrix.hasAccess(deviceKey: devB, service: "home/media/music"))
        XCTAssertEqual(matrix.devices(forService: "home/media/stream").map(\.label), ["Phone-A", "Phone-B"])

        let d = matrix.diff(desired: [
            devA: ["home/media/stream"],
            devB: ["home/media/stream", "home/media/music"],
        ])
        XCTAssertEqual(d.toRevoke.count, 1)
        XCTAssertEqual(d.toRevoke[0].service, "home/media/music")
        XCTAssertEqual(d.toGrantViaInvite.count, 1)
        XCTAssertEqual(d.toGrantViaInvite[0].device, devB)
    }

    func testLocalForwarderValidationAndIdleLifecycle() async {
        let fwd = VeryLinkLocalForwarder()
        XCTAssertFalse(fwd.isAlive)
        XCTAssertEqual(fwd.activeStreams, 0)
        XCTAssertEqual(fwd.boundPort, 0)
        XCTAssertNil(fwd.baseURLString)
        fwd.stop()

        do {
            _ = try await fwd.start(
                homePath: "/tmp/nonexistent-vlink-home",
                host: "bad host!",
                port: 17033,
                gatewayID: String(repeating: "a", count: 64),
                service: "home/media/stream"
            )
            XCTFail("expected error on invalid/unpaired forwarder start")
        } catch let err as VeryPassAdminError {
            switch err {
            case .invalidInput, .authFailed: break
            default: XCTFail("unexpected VeryPassAdminError: \(err)")
            }
        } catch {
            XCTFail("unexpected error: \(error)")
        }
        fwd.stop()
    }

    @MainActor
    func testMultiChannelCommandAndUnreliableFastDatagramLoopback() throws {
        let base = FileManager.default.temporaryDirectory.appendingPathComponent("vlink-ch-\(UUID().uuidString)")
        let homeA = base.appendingPathComponent("a").path
        let homeB = base.appendingPathComponent("b").path
        try FileManager.default.createDirectory(atPath: homeA, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(atPath: homeB, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: base) }

        let server = try LinkNode(home: homeA, bind: "127.0.0.1", acceptIncoming: true)
        let client = try LinkNode(home: homeB, bind: "127.0.0.1", acceptIncoming: false)
        defer { client.close(); server.close() }

        let pairing = try server.pairingText(ttl: 60)
        let cSess = try client.dial(.pairing(pairing), host: "127.0.0.1", timeoutMS: 3000)
        var sSess: LinkSession?
        var connected = false
        for _ in 0..<200 {
            for ev in try server.poll() where ev.kind == .connected { sSess = ev.session }
            for ev in try client.poll() where ev.kind == .connected { connected = true }
            if connected && sSess != nil { break }
            Thread.sleep(forTimeInterval: 0.005)
        }
        guard let serverSession = sSess, connected else {
            XCTFail("loopback session failed to connect")
            return
        }

        // 1. Reliable Command Channel (VLINK_LANE_C)
        try cSess.sendCommand(type: 0x42, bytes: Array("CMD:PLAY".utf8))
        var gotCmd: (UInt8, [UInt8])?
        for _ in 0..<100 {
            _ = try client.poll(); _ = try server.poll()
            if let m = try serverSession.receiveCommand() { gotCmd = m; break }
            Thread.sleep(forTimeInterval: 0.005)
        }
        XCTAssertEqual(gotCmd?.0, 0x42)
        XCTAssertEqual(gotCmd.map { String(decoding: $0.1, as: UTF8.self) }, "CMD:PLAY")

        // 2. Unreliable Fast Channel (VLINK_LANE_R realtime + coalesceKey + ttlMS)
        try cSess.sendFast(Array("FAST:CURSOR:100,200".utf8), lane: .realtime, coalesceKey: 7, ttlMS: 500)
        var gotFast: LinkFastDatagram?
        for _ in 0..<100 {
            _ = try client.poll(); _ = try server.poll()
            if let d = serverSession.receiveFast() { gotFast = d; break }
            Thread.sleep(forTimeInterval: 0.005)
        }
        XCTAssertEqual(gotFast?.lane, .realtime)
        XCTAssertEqual(gotFast.map { String(decoding: $0.bytes, as: UTF8.self) }, "FAST:CURSOR:100,200")
    }

    @MainActor
    func testNetworkObserverTransitionClassificationAndResponsibilityChain() {
        let obs = VeryLinkNetworkObserver(debounceMS: 0)
        var trace: [String] = []

        // Lower priority number (10) runs before higher priority number (50)
        obs.addHandler(priority: 50) { ev in
            trace.append("app:\(ev.transition)")
            return .continueChain
        }
        obs.addHandler(priority: 10) { ev in
            trace.append("transport:\(ev.transition)")
            return ev.transition == .wentOffline ? .handled : .continueChain
        }

        let e1 = VeryLinkNetEvent(kind: .wifi, previousKind: nil, interfaceName: "en0",
                                  supportsIPv4: true, supportsIPv6: true, isExpensive: false,
                                  isConstrained: false, transition: .initial)
        obs.dispatch(e1)
        XCTAssertEqual(trace, ["transport:initial", "app:initial"])

        // Same interface rebind -> optimistic NAT rebind (no teardown)
        XCTAssertEqual(
            VeryLinkNetworkObserver.classifyTransition(previous: e1, kind: .wifi, interfaceName: "en0"),
            .sameInterfaceRebind
        )
        // Interface switch Wi-Fi -> 5G
        XCTAssertEqual(
            VeryLinkNetworkObserver.classifyTransition(previous: e1, kind: .cellular, interfaceName: "pdp_ip0"),
            .interfaceSwitch
        )

        // Handler 10 consumes .wentOffline -> stops chain before priority 50
        trace.removeAll()
        let off = VeryLinkNetEvent(kind: .offline, previousKind: .wifi, interfaceName: "",
                                   supportsIPv4: false, supportsIPv6: false, isExpensive: false,
                                   isConstrained: false, transition: .wentOffline)
        obs.dispatch(off)
        XCTAssertEqual(trace, ["transport:wentOffline"])
    }

    func testDataIdentitySealUnsealAndAADTampingRejection() throws {
        let key = SymmetricKey(size: .bits256)
        let gwA = String(repeating: "a", count: 64)
        let gwB = String(repeating: "b", count: 64)
        let idBytes = Data("vlink-id-secret-test".utf8)
        let peersBytes = Data("vlink-peers/1\n\(gwA) gateway\n".utf8)

        let sealed = try VeryPassDataIdentity.sealBundle(idData: idBytes, peersData: peersBytes, gatewayID: gwA, using: key)
        let (outID, outPeers) = try VeryPassDataIdentity.unsealBundle(sealed, gatewayID: gwA, using: key)
        XCTAssertEqual(outID, idBytes)
        XCTAssertEqual(outPeers, peersBytes)

        // Wrong gatewayID AAD must fail decryption cleanly
        XCTAssertThrowsError(try VeryPassDataIdentity.unsealBundle(sealed, gatewayID: gwB, using: key))
        XCTAssertEqual(VeryPassRole.guest.rawValue, "guest")
        XCTAssertEqual(VeryPassRole.member.rawValue, "member")
        XCTAssertEqual(VeryPassRole.operatorRole.rawValue, "operator")
        XCTAssertEqual(VeryPassRole.admin.rawValue, "admin")

        // Verify extraPeers uses vlink-peers/1 4-column tab format (<64hex>\t<ts>\trelay\t<name>)
        let merged = try VeryPassDataIdentity.mergeExtraPeers(peersBytes, extraPeers: [(id: gwB, name: "relay_b")])
        let mergedText = try XCTUnwrap(String(data: merged, encoding: .utf8))
        let relayLine = mergedText.split(separator: "\n").first { $0.hasPrefix(gwB) }
        XCTAssertEqual(relayLine?.split(separator: "\t").count, 4)
        XCTAssertTrue(relayLine?.contains("\trelay\trelay_b") == true)

        // Deduplication: merging same relayID twice should not duplicate the row
        let mergedAgain = try VeryPassDataIdentity.mergeExtraPeers(merged, extraPeers: [(id: gwB, name: "relay_b")])
        let countB = String(data: mergedAgain, encoding: .utf8)?.components(separatedBy: gwB).count ?? 0
        XCTAssertEqual(countB - 1, 1)

        // Non-UTF8 peers data must throw when extraPeers is non-empty
        XCTAssertThrowsError(try VeryPassDataIdentity.mergeExtraPeers(Data([0xff, 0xfe]), extraPeers: [(id: gwB, name: "relay_b")]))
    }

    func testStartViaRelayAndSetRoleInputValidation() async {
        let gwID = String(repeating: "a", count: 64)
        let fwd = VeryLinkLocalForwarder()
        // relayID == gatewayID must throw invalidInput
        do {
            _ = try await fwd.startViaRelay(
                homePath: "/tmp/nonexistent",
                relayHost: "relay.internal",
                relayPort: 17021,
                relayID: gwID,
                gatewayID: gwID,
                entryRoute: "home/mobile/entry"
            )
            XCTFail("expected invalidInput when relayID == gatewayID")
        } catch let err as VeryPassAdminError {
            if case .invalidInput = err {} else { XCTFail("unexpected error: \(err)") }
        } catch {
            XCTFail("unexpected error: \(error)")
        }

        // setRole must reject .admin and out-of-range ttlSeconds before network I/O
        let client = VeryPassAdminClient(target: VeryPassAdminTarget(
            host: "127.0.0.1", port: 17033, gatewayID: gwID, adminHomePath: "/tmp/nonexistent"
        ))
        do {
            try await client.setRole(.admin, for: String(repeating: "b", count: 64))
            XCTFail("expected invalidInput for .admin")
        } catch let err as VeryPassAdminError {
            if case .invalidInput = err {} else { XCTFail("unexpected error: \(err)") }
        } catch {
            XCTFail("unexpected error: \(error)")
        }
        do {
            try await client.setRole(.guest, for: String(repeating: "b", count: 64), ttlSeconds: 0)
            XCTFail("expected invalidInput for ttlSeconds == 0")
        } catch let err as VeryPassAdminError {
            if case .invalidInput = err {} else { XCTFail("unexpected error: \(err)") }
        } catch {
            XCTFail("unexpected error: \(error)")
        }
    }

    func testPluggableExtensionRegistryAndTLVCodec() throws {
        let reg = LinkExtensionRegistry()
        XCTAssertTrue(LinkExtensionRegistry.isReservedMessageType(0x31))
        XCTAssertTrue(LinkExtensionRegistry.isReservedMessageType(0x55))
        XCTAssertThrowsError(try reg.register(name: "bad", capabilityBit: 1, range: 0x50...0x54) { _, _ in true })

        let box = NSLock()
        nonisolated(unsafe) var received: [UInt8] = []
        try reg.register(name: "statesync.live", capabilityBit: 1 << 0, range: 0x80...0x8f) { t, p in
            box.withLock { received = [t] + p }
            return true
        }
        XCTAssertThrowsError(try reg.register(name: "overlap", capabilityBit: 1 << 1, range: 0x8f...0x95) { _, _ in true })

        let active = reg.negotiate(peerMask: 1 << 0)
        XCTAssertEqual(active, 1 << 0)
        XCTAssertTrue(reg.dispatch(activeMask: active, type: 0x82, payload: [1, 2, 3]))
        XCTAssertEqual(box.withLock { received }, [0x82, 1, 2, 3])
        XCTAssertFalse(reg.dispatch(activeMask: 0, type: 0x82, payload: [1]))

        let enc = try XCTUnwrap(LinkExtensionRegistry.encodeTLV([(0x0101, Array("zstd".utf8)), (0x0102, [0x02])]))
        let dec = try XCTUnwrap(LinkExtensionRegistry.decodeTLV(enc))
        XCTAssertEqual(dec.count, 2)
        XCTAssertEqual(dec[0].tag, 0x0101)
        XCTAssertEqual(String(decoding: dec[0].value, as: UTF8.self), "zstd")
        XCTAssertNil(LinkExtensionRegistry.decodeTLV([0x01, 0x02, 0x00, 0x05, 0xaa])) // truncated
        XCTAssertTrue(LinkExtensionRegistry.isReservedMessageType(0x42))
        XCTAssertTrue(LinkExtensionRegistry.isReservedMessageType(0x43))
    }

    func testSwiftPathPromoterFastConnectAndHysteresis() {
        let p = VeryLinkPathPromoter()
        p.register(VeryLinkPathCandidate(id: "lan", tier: .lan, host: "192.168.1.10", port: 17033))
        p.register(VeryLinkPathCandidate(id: "v6", tier: .direct, host: "2001:db8::1", port: 18090))
        p.register(VeryLinkPathCandidate(id: "la", tier: .primaryRelay, host: "relay-a.internal", port: 17011))
        p.register(VeryLinkPathCandidate(id: "relay_b", tier: .bulkRelay, host: "relay.internal", port: 17021))

        // Cellular first-wave must skip LAN and pick primaryRelay + direct + bulkRelay
        XCTAssertEqual(p.firstWave(onWiFi: false, limit: 3).map(\.id), ["la", "v6", "relay_b"])
        // Wi-Fi first-wave prioritizes LAN first
        XCTAssertEqual(p.firstWave(onWiFi: true, limit: 2).first?.id, "lan")

        p.setActivePrimary("la", nowMS: 1_000)
        p.recordProbe(id: "la", ok: true, rttMS: 136, nowMS: 2_000)
        p.recordProbe(id: "v6", ok: true, rttMS: 28, nowMS: 17_000)
        XCTAssertEqual(p.evaluate(nowMS: 17_000, bulkActiveStreams: 0), .none) // only 1 win
        p.recordProbe(id: "v6", ok: true, rttMS: 26, nowMS: 18_000)
        if case .switchPrimary(let winner) = p.evaluate(nowMS: 18_000, bulkActiveStreams: 0) {
            XCTAssertEqual(winner.id, "v6")
        } else {
            XCTFail("expected switchPrimary to v6 after 2 consecutive wins")
        }

        // Bulk offload activation & 60s sleep
        p.recordProbe(id: "relay_b", ok: true, rttMS: 55, nowMS: 19_000)
        if case .activateBulk(let bulk) = p.evaluate(nowMS: 20_000, bulkActiveStreams: 4) {
            XCTAssertEqual(bulk.id, "relay_b")
        } else {
            XCTFail("expected activateBulk(relay_b)")
        }
        p.recordProbe(id: "v6", ok: true, rttMS: 26, nowMS: 24_000)
        p.recordProbe(id: "relay_b", ok: true, rttMS: 55, nowMS: 24_000)
        XCTAssertEqual(p.evaluate(nowMS: 25_000, bulkActiveStreams: 0), .none)
        p.recordProbe(id: "v6", ok: true, rttMS: 26, nowMS: 80_000)
        p.recordProbe(id: "relay_b", ok: true, rttMS: 55, nowMS: 80_000)
        XCTAssertEqual(p.evaluate(nowMS: 85_000, bulkActiveStreams: 0), .deactivateBulk("relay_b"))
    }

    func testVPNPiercingNetworkResolutionAndRelayProfileDedup() {
        XCTAssertEqual(VeryLinkNetworkObserver.resolvePhysicalKind(defaultKind: .other, wifiUp: true, cellularUp: true), .wifi)
        XCTAssertEqual(VeryLinkNetworkObserver.resolvePhysicalKind(defaultKind: .other, wifiUp: false, cellularUp: true), .cellular)
        XCTAssertEqual(VeryLinkNetworkObserver.resolvePhysicalKind(defaultKind: .offline, wifiUp: false, cellularUp: false), .offline)
        XCTAssertEqual(VeryLinkNetworkObserver.resolvePhysicalKind(defaultKind: .wired, wifiUp: true, cellularUp: false), .wired)

        let gwID = String(repeating: "a", count: 64)
        let rID1 = String(repeating: "b", count: 64)
        let rID2 = String(repeating: "c", count: 64)
        let oldR = VeryPassRelayEndpoint(name: "edge", host: "old.example.net", port: 17021, relayID: rID1, entryRoute: "home/mobile/old")
        let newR = VeryPassRelayEndpoint(name: "edge", host: "relay.internal", port: 17021, relayID: rID1, entryRoute: "home/mobile/direct")
        let extraR = VeryPassRelayEndpoint(name: "primary", host: "relay-a.internal", port: 17011, relayID: rID2, entryRoute: "home/router/entry")
        let p0 = VeryPassGatewayProfile(gatewayID: gwID, lanHost: "192.168.1.10", relays: [oldR])
        let p1 = p0.mergingRelays([newR, extraR])
        XCTAssertEqual(p1.relays.count, 2)
        XCTAssertEqual(p1.relays[0].host, "relay.internal")
        XCTAssertEqual(p1.relays[0].entryRoute, "home/mobile/direct")
        XCTAssertEqual(p1.relays[1].name, "primary")
    }
}
