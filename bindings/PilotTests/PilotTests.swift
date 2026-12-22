import XCTest
@testable import VeryLinkPilot

final class PilotTests: XCTestCase {
    func testOriginNeverForwardsSecrets() {
        XCTAssertEqual(PilotOrigin("http://nas.local:8080/path?pair=example#fragment")?.url.absoluteString, "http://nas.local:8080/")
        XCTAssertNil(PilotOrigin("http://user:pass@nas.local/"))
        XCTAssertNil(PilotOrigin("file:///tmp/foo"))
        XCTAssertNil(PilotOrigin("http://host:0"))
        XCTAssertNil(PilotOrigin("http://host\r\nBad: 1"))
    }

    func testOnlyOneCanonicalServiceCommand() {
        for name in ["home/mac/dsh", "home/box-2/media"] {
            XCTAssertTrue(target(name).valid)
        }
        for name in ["home/mac/dsh\nLIST 1", "home/mac/", "home//nas", "home/../nas", "home/mac/a-", "a/b/c/d"] {
            XCTAssertFalse(target(name).valid)
        }
    }

    private func target(_ service: String) -> PilotTarget {
        PilotTarget(gateway: String(repeating: "a", count: 64), host: "nas.local", service: service, port: 12345)
    }
}
