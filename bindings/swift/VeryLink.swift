import CVeryLink
#if canImport(dnssd) && canImport(Darwin)
import Darwin
import Dispatch
import dnssd
#endif
#if os(iOS) && canImport(UIKit)
import UIKit
import Network
#endif

public struct LinkError: Error, CustomStringConvertible {
    public let code: Int32
    public let description: String

    init(_ result: vlink_result) {
        code = Int32(result.rawValue)
        description = String(cString: vlink_error_string(result))
    }
}

private func check(_ result: vlink_result) throws {
    if result != VLINK_OK { throw LinkError(result) }
}

public struct LinkEvent {
    public enum Kind: Sendable { case connected, disconnected, paired, message, pathChanged }
    public let kind: Kind
    public let session: LinkSession
    public let incoming: Bool
    public let pathID: UInt32
    public let error: LinkError?
    public let reason: String?
}

/// Owns the C node. Poll on the main actor; callbacks only collect snapshots.
@MainActor public final class LinkNode {
    var handle: OpaquePointer?
    private var events: [LinkEvent] = []
    public struct NetworkState: Equatable, Sendable {
        public enum Route: Sendable { case offline, wifi, cellular, other }
        public let route: Route
        public let expensive, constrained, lowPower: Bool
        public init(_ route: Route, expensive: Bool = false, constrained: Bool = false,
                    lowPower: Bool = false) {
            self.route = route
            self.expensive = expensive
            self.constrained = constrained
            self.lowPower = lowPower
        }
    }
    private var network: NetworkState?
    private var foreground = false
    private var gateway: (id: String, host: String, port: UInt16)?
    private var direct: LinkSession?
    private var remote: LinkSession?
    private var resolvedHost: String?
    private var validatedDirect = false
#if canImport(dnssd) && canImport(Darwin)
    private var lookup: GatewayLookup?
#endif
    private var nextAttempt: ContinuousClock.Instant?
    private var failures = 0

    private static func privateIPv4(_ host: String, loopback: Bool) -> Bool {
        let ip = host.split(separator: ".", omittingEmptySubsequences: false).compactMap { UInt8($0) }
        guard ip.count == 4, ip.map(String.init).joined(separator: ".") == host else { return false }
        return ip[0] == 10 || (loopback && ip[0] == 127) || (ip[0] == 172 && (16...31).contains(ip[1])) ||
               (ip[0] == 192 && ip[1] == 168)
    }

    /// Register a paired vlinkd by private IPv4 or a single-label Bonjour host.
    public func configureHomeGateway(deviceID: String, host: String, tcpPort: UInt16) throws {
        guard let handle else { throw LinkError(VLINK_E_CLOSED) }
        var valid = Self.privateIPv4(host, loopback: true)
#if canImport(dnssd) && canImport(Darwin)
        if host.hasSuffix(".local") {
            let label = host.dropLast(6)
            valid = (1...63).contains(label.utf8.count) && label.first != "-" && label.last != "-" &&
                label.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }
        }
#endif
        guard valid, tcpPort != 0,
              deviceID.utf8.count == 64, deviceID.allSatisfy({ $0.isHexDigit }) else {
            throw LinkError(VLINK_E_INVALID_ARGUMENT)
        }
        let deviceID = deviceID.lowercased()
        var record = vlink_peer()
        try check(vlink_node_peer(handle, deviceID, &record))
        if gateway?.id == deviceID && gateway?.host == host && gateway?.port == tcpPort { return }
        let fallback = gateway?.id == deviceID ? remote : nil
        clearHomeGateway()
        remote = fallback
        gateway = (deviceID, host, tcpPort)
        maintainGateway()
    }

    public func clearHomeGateway() {
        stopLookup()
        remote = nil
        gateway = nil
        validatedDirect = false
        direct?.close()
        direct = nil
        failures = 0
        nextAttempt = nil
    }

    /// Borrow an authenticated fallback from the same node. Its owner manages
    /// reconnects and calls this again after a generation change. Never close it.
    public func setGatewayFallback(_ session: LinkSession?) throws {
        if let session {
            guard let gateway, session.matches(node: self, id: gateway.id),
                  direct?.isSameSession(as: session) != true else { throw LinkError(VLINK_E_INVALID_ARGUMENT) }
        }
        remote = session
    }

    public enum GatewayRoute: Sendable { case lan, remote }
    /// Take one snapshot per new request. Receive its reply on this same session.
    public var gatewayRoute: (route: GatewayRoute, session: LinkSession)? {
        guard foreground, let network, network.route != .offline, let gateway else { return nil }
        if let local = homeGatewaySession { return (.lan, local) }
        guard let remote, remote.matches(node: self, id: gateway.id), remote.isWarm else { return nil }
        return (.remote, remote)
    }

    private func stopLookup() {
#if canImport(dnssd) && canImport(Darwin)
        lookup = nil
#endif
        resolvedHost = nil
    }

#if canImport(dnssd) && canImport(Darwin)
    fileprivate func gatewayAddress(_ address: String?, added: Bool) {
        guard foreground, network?.route == .wifi, gateway?.host.hasSuffix(".local") == true else { return }
        guard let address else { stopLookup(); scheduleGatewayRetry(); return }
        guard Self.privateIPv4(address, loopback: false) else { return }
        if added {
            guard resolvedHost != address else { return }
            resolvedHost = address
            // Don't let changing DNS answers bypass failed-dial backoff.
            if direct == nil && nextAttempt == nil {
                maintainGateway()
#if os(iOS) && canImport(UIKit)
                if direct != nil { kickPoll() }
#endif
            }
        } else if resolvedHost == address { resolvedHost = nil }
        // A DNS update is not authority to tear down a verified connection.
    }
#endif

    /// For NEW requests only. nil means keep using the application's existing
    /// authenticated fallback. Never replay outstanding requests across sessions.
    public var homeGatewaySession: LinkSession? {
        guard foreground, network?.route == .wifi, let gateway, let direct,
              direct.matches(node: self, id: gateway.id), direct.isWarm
        else { return nil }
        return direct
    }

    private func maintainGateway() {
        guard let gateway, foreground, network?.route == .wifi else { stopLookup(); return }
        if gateway.host.hasSuffix(".local") {
#if canImport(dnssd) && canImport(Darwin)
            if lookup == nil && (nextAttempt.map { ContinuousClock.now >= $0 } ?? true) {
                nextAttempt = nil
                lookup = GatewayLookup(node: self, host: gateway.host)
                if lookup == nil { scheduleGatewayRetry() }
            }
#endif
        } else { resolvedHost = gateway.host }
        if let direct {
            if !direct.isClosed {
                if !validatedDirect && homeGatewaySession != nil { validatedDirect = true; failures = 0 }
                return
            }
            self.direct = nil
            if !validatedDirect { scheduleGatewayRetry(); return }
            validatedDirect = false
        }
        if let nextAttempt, ContinuousClock.now < nextAttempt { return }
        guard let resolvedHost else { return }
        nextAttempt = nil
        do {
            direct = try dial(.device(gateway.id, udpPort: 0), host: resolvedHost,
                              tcpPort: gateway.port, timeoutMS: 1200)
        } catch { scheduleGatewayRetry() }
    }

    private func scheduleGatewayRetry() {
        failures = min(6, failures + 1)
        let seconds = network?.lowPower == true || network?.constrained == true || network?.expensive == true
            ? 60 : min(60, 1 << min(6, failures))
        nextAttempt = ContinuousClock.now.advanced(by: .seconds(seconds))
    }

    /// Report default route changes, not every NWPath callback. Cost-only
    /// updates adjust the budget without interrupting a healthy session.
    public func setNetwork(_ state: NetworkState) throws {
        guard let handle else { throw LinkError(VLINK_E_CLOSED) }
        guard network != state else { return }
        var flags: UInt32 = 0
        if state.expensive || state.route == .cellular { flags |= UInt32(VLINK_NET_METERED) }
        if state.constrained { flags |= UInt32(VLINK_NET_CONSTRAINED) }
        if state.lowPower { flags |= UInt32(VLINK_NET_LOW_POWER) }
        if state.route == .offline { flags |= UInt32(VLINK_NET_UNAVAILABLE) }
        else if let network, network.route != state.route { flags |= UInt32(VLINK_NET_CHANGED) }
        try check(vlink_node_set_network(handle, flags))
        let changed = network?.route != state.route
        network = state
        if changed {
            nextAttempt = nil
            failures = 0
            if state.route == .cellular || state.route == .other {
                direct?.close()
                direct = nil
                validatedDirect = false
            }
            maintainGateway()
        }
    }

#if os(iOS) && canImport(UIKit)
    private var activityObservers: [NSObjectProtocol] = []
    private var pathMonitor: NWPathMonitor?
    private var wakeTask: Task<Void, Never>?

    // Flush challenges immediately, without draining the application's events.
    private func kickPoll() {
        guard foreground, network?.route != .offline, let handle else { return }
        wakeTask?.cancel()
        _ = vlink_poll(handle, 0)
        maintainGateway()
        // A short, bounded bridge while the application's event loop wakes.
        wakeTask = Task { @MainActor [weak self] in
            for delay in [10, 20, 40, 80, 110, 15, 150, 250, 400, 750] {
                do { try await Task.sleep(for: .milliseconds(delay)) } catch { return }
                guard !Task.isCancelled, let self, self.foreground,
                      self.network?.route != .offline, let ptr = self.handle else { return }
                _ = vlink_poll(ptr, 0)
                self.maintainGateway()
            }
        }
    }

    private func reportPath(_ path: NWPath) {
        let route: NetworkState.Route = path.status != .satisfied ? .offline :
            path.usesInterfaceType(.cellular) ? .cellular : path.usesInterfaceType(.wifi) ? .wifi : .other
        let changed = network?.route != route
        try? setNetwork(NetworkState(route, expensive: path.isExpensive, constrained: path.isConstrained,
                                     lowPower: ProcessInfo.processInfo.isLowPowerModeEnabled))
        if changed && route != .offline { kickPoll() }
    }

    /// Opt in once, before dialing. UIKit posts these on the main thread.
    /// Extensions and apps with custom lifecycles should use setActivity directly.
    @available(iOSApplicationExtension, unavailable)
    public func observeAppActivity() throws {
        guard handle != nil else { throw LinkError(VLINK_E_CLOSED) }
        guard activityObservers.isEmpty else { return }
        // Until the first asynchronous path report, defer speculative sockets.
        if network == nil { try setNetwork(NetworkState(.other, constrained: true)) }
        try setActivity(UIApplication.shared.applicationState == .background ? .background : .interactive)
        let monitor = NWPathMonitor()
        pathMonitor = monitor
        monitor.pathUpdateHandler = { [weak self] _ in
            MainActor.assumeIsolated {
                // A queued pre-suspend notification may describe the old route.
                if let path = self?.pathMonitor?.currentPath { self?.reportPath(path) }
            }
        }
        monitor.start(queue: .main)
        activityObservers.append(NotificationCenter.default.addObserver(
            forName: .NSProcessInfoPowerStateDidChange, object: nil, queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                if let path = self?.pathMonitor?.currentPath { self?.reportPath(path) }
            }
        })
        let notifications: [(Notification.Name, Activity)] = [
            (UIApplication.didEnterBackgroundNotification, .background),
            (UIApplication.willEnterForegroundNotification, .resume)
        ]
        for (name, activity) in notifications {
            activityObservers.append(NotificationCenter.default.addObserver(
                forName: name, object: nil, queue: .main
            ) { [weak self] _ in
                MainActor.assumeIsolated {
                    if activity == .resume, let path = self?.pathMonitor?.currentPath {
                        self?.reportPath(path)
                    }
                    try? self?.setActivity(activity)
                    if activity == .resume { self?.kickPoll() }
                }
            })
        }
    }
#endif

    public init(home: String, bind: String = "127.0.0.1", tcpPort: UInt16 = 0,
                acceptIncoming: Bool = false) throws {
        guard !home.utf8.contains(0), !bind.utf8.contains(0) else { throw LinkError(VLINK_E_INVALID_ARGUMENT) }
        var opts = vlink_options()
        opts.struct_size = MemoryLayout<vlink_options>.size
        opts.version = 1
        opts.config.tcp_port = tcpPort
        try home.withCString { path in
            try bind.withCString { address in
                opts.config.identity_home = path
                opts.config.bind_addr = address
                try check(vlink_open(&opts, &handle))
            }
        }
        if acceptIncoming {
            vlink_node_set_accept(handle, { _, session in
                _ = vlink_session_enable_messages(session)
            }, nil)
        }
        vlink_node_set_event_handler(handle, { context, event in
            guard let context, let event else { return }
            MainActor.assumeIsolated {
                let node = Unmanaged<LinkNode>.fromOpaque(context).takeUnretainedValue()
                node.collect(event.pointee)
            }
        }, Unmanaged.passUnretained(self).toOpaque())
    }

    isolated deinit { close() }

    public func close() {
        guard let ptr = handle else { return }
        clearHomeGateway()
#if os(iOS) && canImport(UIKit)
        wakeTask?.cancel()
        wakeTask = nil
        for token in activityObservers { NotificationCenter.default.removeObserver(token) }
        activityObservers.removeAll()
        pathMonitor?.cancel()
        pathMonitor = nil
#endif
        handle = nil
        vlink_node_set_event_handler(ptr, nil, nil)
        vlink_node_close(ptr)
        events.removeAll()
    }

    private func collect(_ event: vlink_event) {
        let kind: LinkEvent.Kind
        switch event.type {
        case VLINK_EVENT_CONNECTED: kind = .connected
        case VLINK_EVENT_DISCONNECTED: kind = .disconnected
        case VLINK_EVENT_PAIRED: kind = .paired
        case VLINK_EVENT_MESSAGE: kind = .message
        case VLINK_EVENT_PATH_CHANGED: kind = .pathChanged
        default: return
        }
        guard let ptr = event.session else { return }
        let session = LinkSession(node: self, ptr: ptr)
        events.append(LinkEvent(kind: kind, session: session, incoming: event.incoming != 0,
                                pathID: event.path_id, error: event.result == VLINK_OK ? nil : LinkError(event.result),
                                reason: event.reason.map { String(cString: $0) }))
    }

    public enum Activity: Sendable { case systemDefault, interactive, background, resume }

    /// Call on scene transitions or a confirmed network change, before poll().
    /// Resume is one-shot; new sessions inherit interactive behaviour.
    public func setActivity(_ activity: Activity) throws {
        guard let handle else { throw LinkError(VLINK_E_CLOSED) }
        let mode: vlink_activity = switch activity {
        case .systemDefault: VLINK_ACTIVITY_DEFAULT
        case .interactive: VLINK_ACTIVITY_INTERACTIVE
        case .background: VLINK_ACTIVITY_BACKGROUND
        case .resume: VLINK_ACTIVITY_RESUME
        }
        try check(vlink_node_set_activity(handle, mode))
        foreground = activity == .interactive || activity == .resume
        if activity == .resume { nextAttempt = nil; failures = 0 }
#if os(iOS) && canImport(UIKit)
        if !foreground { wakeTask?.cancel() }
#endif
        maintainGateway()
    }

    public func poll() throws -> [LinkEvent] {
        guard let handle else { throw LinkError(VLINK_E_CLOSED) }
        guard vlink_poll(handle, 0) == 0 else { throw LinkError(VLINK_E_IO) }
        maintainGateway()
        defer { events = [] }
        return events
    }

    public var deviceID: String? {
        guard let handle, let id = vlink_node_public_key(handle) else { return nil }
        return String(cString: id)
    }

    public var udpPort: UInt16 { handle.map { vlink_node_udp_port($0) } ?? 0 }

    public func pairingText(ttl: Int32 = 120) throws -> String {
        guard let handle else { throw LinkError(VLINK_E_CLOSED) }
        guard ttl > 0, let text = vlink_pairing_text(handle, ttl) else { throw LinkError(VLINK_E_INVALID_ARGUMENT) }
        defer { vlink_free(text) }
        return String(cString: text)
    }

    public enum Target { case pairing(String), device(String, udpPort: UInt16) }

    public func dial(_ target: Target, host: String, tcpPort: UInt16 = 0,
                     timeoutMS: UInt32 = 0) throws -> LinkSession {
        guard let handle else { throw LinkError(VLINK_E_CLOSED) }
        guard !host.utf8.contains(0) else { throw LinkError(VLINK_E_INVALID_ARGUMENT) }
        var opts = vlink_dial_options()
        opts.struct_size = MemoryLayout<vlink_dial_options>.size
        opts.version = 1
        opts.tcp_port = tcpPort
        opts.timeout_ms = timeoutMS
        var ptr: OpaquePointer?
        try host.withCString { address in
            opts.host = address
            switch target {
            case .pairing(let text):
                guard !text.utf8.contains(0) else { throw LinkError(VLINK_E_INVALID_ARGUMENT) }
                try text.withCString {
                    opts.pairing_text = $0
                    try check(vlink_dial(handle, &opts, &ptr))
                }
            case .device(let id, let port):
                guard !id.utf8.contains(0) else { throw LinkError(VLINK_E_INVALID_ARGUMENT) }
                opts.udp_port = port
                try id.withCString { try check(vlink_dial_peer(handle, $0, &opts, &ptr)) }
            }
        }
        guard let ptr else { throw LinkError(VLINK_E_UNKNOWN) }
        try check(vlink_session_enable_messages(ptr))
        return LinkSession(node: self, ptr: ptr)
    }
}

#if canImport(dnssd) && canImport(Darwin)
/// One system-managed mDNS query. All callbacks and teardown run on main.
@MainActor private final class GatewayLookup {
    private var ref: DNSServiceRef?
    private weak var node: LinkNode?

    init?(node: LinkNode, host: String) {
        self.node = node
        let context = Unmanaged.passUnretained(self).toOpaque()
        let rc = DNSServiceGetAddrInfo(&ref, 0, 0,
            UInt32(kDNSServiceProtocol_IPv4), host + ".", { _, flags, _, error, _, addr, _, context in
                guard let context else { return }
                let query = Unmanaged<GatewayLookup>.fromOpaque(context).takeUnretainedValue()
                var ip: String?
                if error == 0, let addr, addr.pointee.sa_family == AF_INET {
                    var buffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                    if getnameinfo(addr, socklen_t(addr.pointee.sa_len), &buffer, socklen_t(buffer.count),
                                   nil, 0, NI_NUMERICHOST) == 0 {
                        ip = String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
                    }
                }
                let address = ip
                MainActor.assumeIsolated {
                    query.node?.gatewayAddress(address, added: flags & UInt32(kDNSServiceFlagsAdd) != 0)
                }
            }, context)
        guard rc == 0, let ref, DNSServiceSetDispatchQueue(ref, .main) == 0 else { return nil }
    }

    isolated deinit { if let ref { DNSServiceRefDeallocate(ref) } }
}
#endif

/// A retained session does not keep its node alive. Events can wrap the same
/// C session in different Swift objects; compare with isSameSession(as:).
@MainActor public final class LinkSession {
    weak var node: LinkNode?
    let ptr: OpaquePointer

    fileprivate init(node: LinkNode, ptr: OpaquePointer) {
        self.node = node
        self.ptr = ptr
        precondition(vlink_session_retain(ptr) == 0)
    }

    isolated deinit {
        if node?.handle != nil { _ = vlink_session_release(ptr) }
    }

    public func isSameSession(as other: LinkSession) -> Bool {
        node?.handle != nil && node === other.node && ptr == other.ptr
    }

    fileprivate var isClosed: Bool { node?.handle == nil || vlink_session_get_state(ptr) == VLINK_CLOSED }

    fileprivate var isWarm: Bool {
        (try? pathQuality().contains { $0.active && $0.warm }) == true
    }

    fileprivate func matches(node: LinkNode, id: String) -> Bool {
        guard self.node === node, let handle = node.handle, vlink_session_get_state(ptr) == VLINK_OPEN else { return false }
        var peer = vlink_peer(), paired = vlink_peer()
        var text = [CChar](repeating: 0, count: 65)
        return vlink_session_peer(ptr, &peer) == VLINK_OK && vlink_peer_device_id(&peer, &text) == VLINK_OK &&
            text.elementsEqual(id.utf8CString) && vlink_node_peer(handle, id, &paired) == VLINK_OK
    }

    public func close() {
        if node?.handle != nil { vlink_session_close(ptr) }
    }

    public struct PathQuality: Sendable {
        public let id, rttMS, smoothedMS, jitterMS: UInt32
        public let replies, misses: UInt64
        public let ageMS: UInt64?
        public let active, warm: Bool
    }

    public func pathQuality() throws -> [PathQuality] {
        guard node?.handle != nil else { throw LinkError(VLINK_E_CLOSED) }
        return try (0..<vlink_session_path_count(ptr)).map { index in
            var q = vlink_path_quality()
            try check(vlink_session_path_quality(ptr, index, &q))
            return PathQuality(id: q.id, rttMS: q.rtt_ms, smoothedMS: q.smoothed_ms,
                               jitterMS: q.jitter_ms, replies: q.replies, misses: q.misses,
                               ageMS: q.age_ms == UInt64.max ? nil : q.age_ms,
                               active: q.active != 0, warm: q.warm != 0)
        }
    }

    public func send(type: UInt8, bytes: [UInt8]) throws {
        guard node?.handle != nil else { throw LinkError(VLINK_E_CLOSED) }
        guard type != 0x31, type != 0x32, !(0x50...0x56).contains(type) else { throw LinkError(VLINK_E_INVALID_ARGUMENT) }
        try bytes.withUnsafeBytes { try check(vlink_session_send_message_ex(ptr, type, $0.baseAddress, $0.count)) }
    }

    /// For the pilot's dedicated, single-request node only. The caller owns
    /// polling; never drain events from a production node behind its back.
    @_spi(Pilot) public func firstLine(service: String, request: [UInt8],
                                     deadline: ContinuousClock.Instant) async throws -> [UInt8] {
        guard let node, !isClosed, !service.utf8.contains(0), request.count <= 4096 else {
            throw LinkError(VLINK_E_INVALID_ARGUMENT)
        }
        var raw: OpaquePointer?
        guard vlink_stream_open(ptr, service, &raw) == nil, let raw else { throw LinkError(VLINK_E_IO) }
        defer { if !isClosed { _ = vlink_stream_close(raw) } }
        var sent = false, line = [UInt8](), buffer = [UInt8](repeating: 0, count: 512)
        while ContinuousClock.now < deadline {
            try Task.checkCancellation()
            _ = try node.poll()
            guard !isClosed else { throw LinkError(VLINK_E_CLOSED) }
            if !sent && vlink_stream_ready(raw) != 0 {
                guard request.withUnsafeBytes({ vlink_stream_write(raw, $0.baseAddress, $0.count) }) == nil
                else { throw LinkError(VLINK_E_IO) }
                sent = true
            }
            if sent {
                let n = buffer.withUnsafeMutableBytes { vlink_stream_read(raw, $0.baseAddress, $0.count) }
                line.append(contentsOf: buffer.prefix(n))
                if let end = line.firstIndex(of: 10) { return Array(line[..<end]) }
            }
            guard line.count < 2048, vlink_stream_eof(raw) == 0 else { throw LinkError(VLINK_E_IO) }
            try await Task.sleep(for: .milliseconds(4))
        }
        throw LinkError(VLINK_E_TIMEOUT)
    }

    /// nil means WOULD_BLOCK. An empty payload is a real message.
    public func receive() throws -> (type: UInt8, bytes: [UInt8])? {
        guard node?.handle != nil else { throw LinkError(VLINK_E_CLOSED) }
        var type: UInt8 = 0
        var size = 0
        let result = vlink_session_recv_message_ex(ptr, &type, nil, 0, &size)
        if result == VLINK_E_WOULD_BLOCK { return nil }
        if result == VLINK_OK { return (type, []) }
        guard result == VLINK_E_BUFFER_TOO_SMALL else { throw LinkError(result) }
        var bytes = [UInt8](repeating: 0, count: size)
        try bytes.withUnsafeMutableBytes {
            try check(vlink_session_recv_message_ex(ptr, &type, $0.baseAddress, $0.count, &size))
        }
        return (type, bytes)
    }
}
