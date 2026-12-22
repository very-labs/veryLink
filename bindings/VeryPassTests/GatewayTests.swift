#if os(macOS)
import Foundation
import XCTest
import AppKit
@_spi(Pilot) @testable import VeryPass
@testable import VeryLinkPilot

final class GatewayTests: XCTestCase {
    func testCameraPayloadAndGrant() async throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let build = ProcessInfo.processInfo.environment["VERYPASS_BUILD"] ?? root.appendingPathComponent("build-nas-auth").path
        guard FileManager.default.isExecutableFile(atPath: build + "/gateway_pair") else {
            throw XCTSkip("Build the gateway fixture first; see docs/24-pocket-verypass.md")
        }
        let server = Process(), input = Pipe(), output = Pipe()
        server.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        server.arguments = ["python3", "-B", root.appendingPathComponent("tests/verypass_fixture.py").path, build]
        server.standardInput = input; server.standardOutput = output
        try server.run()
        defer {
            input.fileHandleForWriting.closeFile()
            server.waitUntilExit()
            XCTAssertEqual(server.terminationStatus, 0)
        }
        func request(_ cmd: String) throws -> String {
            try input.fileHandleForWriting.write(contentsOf: Data((cmd + "\n").utf8))
            var data = Data()
            while data.count < 2048, let chunk = try output.fileHandleForReading.read(upToCount: 1), !chunk.isEmpty {
                if chunk.first == 10 { return String(decoding: data, as: UTF8.self) }
                data.append(chunk)
            }
            throw VeryPassError.connection
        }
        let home = try URL(fileURLWithPath: request("home"))
        let raw = try request("invite")
        let nas = try XCTUnwrap(VeryPassInvite.parse(raw))
        XCTAssertNil(nas.dshURL)
        XCTAssertThrowsError(try VeryPassInvite.parse(raw.replacingOccurrences(of: nas.gateway, with: String(repeating: "a", count: 64))))
        XCTAssertThrowsError(try VeryPassInvite.parse(raw.replacingOccurrences(of: nas.host, with: "192.168.1.5")))
        XCTAssertThrowsError(try VeryPassInvite.parse(raw.replacingOccurrences(of: "{", with: "{\"v\":1,")))
        XCTAssertThrowsError(try VeryPassInvite.parse(raw.replacingOccurrences(of: "{", with: "{\"unexpected\":2,")))
        let business = "http://192.168.1.8:3091/?pair=" + UUID().uuidString
        let image = try CombinedQR.make(invitation: raw, dsh: business)
        let png = try XCTUnwrap(NSBitmapImageRep(cgImage: image).representation(using: .png, properties: [:]))
        let scanned = try XCTUnwrap(InviteImage.decode(png))
        let combined = try XCTUnwrap(VeryPassInvite.parse(scanned))
        XCTAssertTrue(combined.dshURL == business)
        let receipt = try await VeryPassWallet(root: home).enroll(combined)
        XCTAssertFalse(receipt.alreadyGranted)
        let wallet = VeryPassWallet(root: home)
        let repeatScan = try await wallet.enroll(nas)
        XCTAssertTrue(repeatScan.alreadyGranted && repeatScan.device == receipt.device)
        let origin = try XCTUnwrap(PilotOrigin(request("origin") + "/discard?pair=discard"))
        let target = PilotTarget(gateway: nas.gateway, host: nas.host, service: nas.service, port: nas.port)
        let saved = try JSONEncoder().encode(target)
        XCTAssertEqual(try JSONDecoder().decode(PilotTarget.self, from: saved), target)
        let metadata = try XCTUnwrap(JSONSerialization.jsonObject(with: saved) as? [String: Any])
        XCTAssertEqual(Set(metadata.keys), ["gateway", "host", "service", "port"])
        let folder = try wallet.enrolledHome(nas.gateway)
        let baseline = try await PilotProbe.baseline(origin)
        XCTAssertEqual(baseline.status, 307)
        let direct = try await PilotProbe.direct(target, origin: origin, home: folder)
        XCTAssertEqual(direct.status, baseline.status)
        XCTAssertTrue(try request("revoke") == receipt.device)
        do {
            _ = try await PilotProbe.direct(target, origin: origin, home: folder)
            XCTFail("revoked device reached the HTTP service")
        } catch PilotFailure.resolve {}
        do {
            _ = try await wallet.enroll(nas)
            XCTFail("revoked device reused spent ticket")
        } catch VeryPassError.denied {}
        let fresh = try XCTUnwrap(VeryPassInvite.parse(request("invite")))
        let renewed = try await wallet.enroll(fresh)
        XCTAssertTrue(!renewed.alreadyGranted && renewed.device == receipt.device)
    }
}
#endif
