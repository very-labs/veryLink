import Foundation
import Network

/// A local `vlinkd` gateway discovered on LAN (via Bonjour `_verylink._tcp` or host probe).
public struct VeryPassDiscoveredGateway: Identifiable, Hashable, Sendable {
    public let id: String
    public let name: String
    public let host: String
    public let port: UInt16
    public let gatewayID: String?
    public let source: String  // "bonjour" | "probe"

    public init(
        name: String,
        host: String,
        port: UInt16,
        gatewayID: String? = nil,
        source: String = "bonjour"
    ) {
        self.id = "\(host):\(port)"
        self.name = name
        self.host = host
        self.port = port
        self.gatewayID = gatewayID
        self.source = source
    }
}

/// Scans the local network for `vlinkd` gateways using Bonjour (`_verylink._tcp`)
/// plus fast TCP reachability probes against known LAN host hints.
@MainActor
public final class VeryPassDiscovery: ObservableObject {
    /// Default canonical private gateway host (no port needed; overridable by caller).
    public nonisolated static let defaultGatewayHost = "reg.vlink"
    public nonisolated static let defaultGatewayPort: UInt16 = 17033

    @Published public private(set) var gateways: [VeryPassDiscoveredGateway] = []
    @Published public private(set) var isScanning = false
    @Published public private(set) var statusNote: String = ""

    private var browser: NWBrowser?
    private var probeTask: Task<Void, Never>?
    private let queue = DispatchQueue(label: "VeryPass.discovery", qos: .userInitiated)

    public init() {}

    public func startScan(
        serviceType: String = "_verylink._tcp",
        defaultHost: String = VeryPassDiscovery.defaultGatewayHost,
        defaultPort: UInt16 = VeryPassDiscovery.defaultGatewayPort,
        probeHints: [(name: String, host: String, port: UInt16)]? = nil
    ) {
        let hints = probeHints ?? [
            ("默认网关 (\(defaultHost))", defaultHost, defaultPort),
            ("NAS 网关 (nas.local)", "nas.local", defaultPort),
        ]
        stopScan()
        gateways = []
        isScanning = true
        statusNote = "正在扫描局域网 vlinkd 网关…"

        let params = NWParameters()
        params.includePeerToPeer = false
        let b = NWBrowser(for: .bonjourWithTXTRecord(type: serviceType, domain: "local."), using: params)
        b.stateUpdateHandler = { [weak self] state in
            Task { @MainActor [weak self] in
                guard let self, self.browser === b else { return }
                switch state {
                case .ready:
                    self.statusNote = "局域网扫描中（mDNS + 端口探测）"
                case .failed(let err):
                    self.statusNote = "mDNS 不可用：\(err.localizedDescription)"
                default:
                    break
                }
            }
        }
        b.browseResultsChangedHandler = { [weak self] results, _ in
            Task { @MainActor [weak self] in
                guard let self, self.browser === b else { return }
                for r in results {
                    if case .service(let name, _, _, _) = r.endpoint {
                        var gwID: String?
                        var host: String?
                        var port: UInt16 = 17033
                        if case .bonjour(let txt) = r.metadata {
                            if let rawID = txt["gateway"] ?? txt["id"], VeryPassLANBeacon.isValidGatewayID(rawID) {
                                gwID = rawID
                            }
                            if let h = txt["host"], VeryPassLANBeacon.isPrivateLANIPv4(h) { host = h }
                            if let pStr = txt["port"], let p = UInt16(pStr), p > 0 { port = p }
                        }
                        if let validHost = host {
                            self.merge(VeryPassDiscoveredGateway(
                                name: name,
                                host: validHost,
                                port: port,
                                gatewayID: gwID,
                                source: "bonjour"
                            ))
                        }
                    }
                }
            }
        }
        browser = b
        b.start(queue: queue)

        probeTask = Task { [weak self] in
            await withTaskGroup(of: VeryPassDiscoveredGateway?.self) { group in
                for hint in hints {
                    group.addTask {
                        let open = await Self.tcpReachable(host: hint.host, port: hint.port, timeout: 1.5)
                        return open ? VeryPassDiscoveredGateway(
                            name: hint.name,
                            host: hint.host,
                            port: hint.port,
                            gatewayID: nil,
                            source: "probe"
                        ) : nil
                    }
                }
                for await found in group {
                    if Task.isCancelled { return }
                    if let gw = found {
                        await MainActor.run { [weak self] in self?.merge(gw) }
                    }
                }
            }
            guard !Task.isCancelled else { return }
            await MainActor.run { [weak self] in
                guard let self else { return }
                self.browser?.cancel()
                self.browser = nil
                self.isScanning = false
                if self.gateways.isEmpty {
                    self.statusNote = "未在局域网发现开放端口，可手动填写或扫码"
                } else {
                    self.statusNote = "已发现 \(self.gateways.count) 个局域网网关"
                }
            }
        }
    }

    public func stopScan() {
        browser?.cancel()
        browser = nil
        probeTask?.cancel()
        probeTask = nil
        isScanning = false
    }

    /// Find the latest LAN gateway matching a pinned 64-hex `gatewayID` (mDNS fallback after router IP change).
    public func gateway(forID gatewayID: String) -> VeryPassDiscoveredGateway? {
        gateways.first { $0.gatewayID == gatewayID }
    }

    private func merge(_ gw: VeryPassDiscoveredGateway) {
        if let idx = gateways.firstIndex(where: { $0.id == gw.id }) {
            if gateways[idx].gatewayID == nil, gw.gatewayID != nil {
                gateways[idx] = gw
            }
        } else {
            gateways.append(gw)
        }
    }

    private static func isSafeHost(_ h: String) -> Bool {
        guard !h.isEmpty, h.utf8.count <= 64 else { return false }
        return h.utf8.allSatisfy { b in
            (48...57).contains(b) || (65...90).contains(b) || (97...122).contains(b) || b == 46 || b == 45
        }
    }

    private final class ProbeGate: @unchecked Sendable {
        private let lock = NSLock()
        private var finished = false
        func claim() -> Bool {
            lock.lock()
            defer { lock.unlock() }
            if finished { return false }
            finished = true
            return true
        }
    }

    private static func tcpReachable(host: String, port: UInt16, timeout: TimeInterval) async -> Bool {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else { return false }
        let conn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: .tcp)
        return await withCheckedContinuation { cont in
            let gate = ProbeGate()
            @Sendable func finish(_ ok: Bool) {
                guard gate.claim() else { return }
                conn.cancel()
                cont.resume(returning: ok)
            }
            conn.stateUpdateHandler = { state in
                switch state {
                case .ready: finish(true)
                case .failed, .cancelled: finish(false)
                default: break
                }
            }
            let q = DispatchQueue(label: "VeryPass.probe.\(host).\(port)")
            conn.start(queue: q)
            q.asyncAfter(deadline: .now() + timeout) { finish(false) }
        }
    }
}
