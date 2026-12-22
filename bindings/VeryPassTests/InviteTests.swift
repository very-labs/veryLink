import XCTest
@testable import VeryPass

final class InviteTests: XCTestCase {
    func testRouting() throws {
        XCTAssertNil(try VeryPassInvite.parse("https://desktop.local/?pair=example"))
        XCTAssertNil(try VeryPassInvite.parse("http://desktop.local/"))
        for bad in ["{}", "{\"v\":1}", "{\"ticket\":null}", "{\"v\":1,\"v\":1}", "{" + String(repeating: "1", count: 4096)] {
            XCTAssertThrowsError(try VeryPassInvite.parse(bad))
        }
    }

    func testBusinessIsolation() throws {
        XCTAssertEqual(try VeryPassInvite.businessHost("https://desktop.local:4321/?pair=temporary"), "https://desktop.local:4321")
        for bad in ["https://user@desktop.local/?pair=x", "https://host/?token=x", "https://host/?pair=", "https://host/?pair=x&pair=y", "https://host/?pair=x#frag", "https://host/?pair=x&token=y", "file:///tmp/?pair=x"] {
            XCTAssertThrowsError(try VeryPassInvite.businessHost(bad))
        }
    }
}
