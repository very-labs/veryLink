import Foundation
@_spi(Pilot) import VeryLink
@_spi(Pilot) import VeryPass

struct PilotOrigin {
    let url: URL
    let authority: String

    init?(_ input: String) {
        guard input.utf8.allSatisfy({ (33...126).contains($0) }),
              var c = URLComponents(string: input, encodingInvalidCharacters: false),
              c.scheme == "http" || c.scheme == "https", c.user == nil, c.password == nil,
              let host = c.host, !host.isEmpty, c.percentEncodedHost == host,
              (1...65535).contains(c.port ?? 80) else { return nil }
        c.path = "/"; c.query = nil; c.fragment = nil
        guard let url = c.url else { return nil }
        self.url = url
        self.authority = host + (c.port.map { ":\($0)" } ?? "")
    }
}

private final class NoRedirect: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) { completionHandler(nil) }
}

struct PilotTarget: Sendable, Codable, Equatable {
    let gateway, host, service: String
    let port: UInt16

    var valid: Bool {
        let parts = service.split(separator: "/", omittingEmptySubsequences: false)
        return port > 0 && gateway.utf8.count == 64 && gateway.allSatisfy(\.isHexDigit) &&
            !host.isEmpty && parts.count == 3 && parts.allSatisfy { part in
                (1...31).contains(part.utf8.count) && part.first != "-" && part.last != "-" &&
                part.utf8.allSatisfy { (97...122).contains($0) || (48...57).contains($0) || $0 == 45 }
            }
    }
}

enum PilotFailure: String, Error {
    case address = "请检查服务地址"
    case enrollment = "本应用尚未登记该网关或身份不可用"
    case connection = "未连上已配对网关，请检查 Wi-Fi、局域网权限与端口"
    case resolve = "服务未授权、离线或网关未响应"
    case response = "未收到有效 HTTP 响应，请检查服务是否为 HTTP"
}

struct PilotSample: Sendable {
    let status: Int
    let elapsed: Duration
    var summary: String {
        let c = elapsed.components
        return "HTTP \(status) · \(c.seconds * 1000 + c.attoseconds / 1_000_000_000_000_000) ms"
    }
}

enum PilotProbe {
    static func baseline(_ origin: PilotOrigin) async throws -> PilotSample {
        let config = URLSessionConfiguration.ephemeral
        config.urlCredentialStorage = nil; config.httpCookieStorage = nil; config.urlCache = nil
        config.timeoutIntervalForResource = 6
        let session = URLSession(configuration: config, delegate: NoRedirect(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        var request = URLRequest(url: origin.url)
        request.httpMethod = "HEAD"
        let start = ContinuousClock.now
        let (_, response) = try await session.data(for: request)
        guard let result = response as? HTTPURLResponse else { throw PilotFailure.response }
        return PilotSample(status: result.statusCode, elapsed: start.duration(to: .now))
    }

    @MainActor static func direct(_ target: PilotTarget, origin: PilotOrigin, home: URL) async throws -> PilotSample {
        guard target.valid else { throw PilotFailure.address }
        let start = ContinuousClock.now
        let deadline = start.advanced(by: .seconds(6))
        let node = try LinkNode(home: home.path, bind: "0.0.0.0")
        defer { node.close() }
#if os(iOS)
        try node.observeAppActivity()
#else
        try node.setNetwork(.init(.wifi))
        try node.setActivity(.interactive)
#endif
        try node.configureHomeGateway(deviceID: target.gateway, host: target.host, tcpPort: target.port)
        while node.homeGatewaySession == nil {
            guard ContinuousClock.now < deadline else { throw PilotFailure.connection }
            _ = try node.poll()
            try await Task.sleep(for: .milliseconds(4))
        }
        guard let session = node.homeGatewaySession else { throw PilotFailure.connection }
        try session.send(type: 0x66, bytes: Array("RESOLVE \(target.service)".utf8))
        while ContinuousClock.now < deadline {
            try Task.checkCancellation()
            _ = try node.poll()
            guard let msg = try session.receive() else { try await Task.sleep(for: .milliseconds(4)); continue }
            let alias = String(decoding: msg.bytes.dropFirst(3), as: UTF8.self)
            guard msg.type == 0x67, msg.bytes.starts(with: "OK ".utf8), alias.utf8.count == 30,
                  alias.allSatisfy(\.isHexDigit) else { throw PilotFailure.resolve }
            let request = "HEAD / HTTP/1.1\r\nHost: \(origin.authority)\r\nConnection: close\r\n\r\n"
            guard let line = try? await session.firstLine(service: alias, request: Array(request.utf8), deadline: deadline)
            else { throw PilotFailure.response }
            let parts = String(decoding: line, as: UTF8.self).split(separator: " ")
            guard parts.count >= 2, parts[0] == "HTTP/1.1" || parts[0] == "HTTP/1.0",
                  let status = Int(parts[1]), (100...599).contains(status) else { throw PilotFailure.response }
            return PilotSample(status: status, elapsed: start.duration(to: .now))
        }
        throw PilotFailure.resolve
    }
}
