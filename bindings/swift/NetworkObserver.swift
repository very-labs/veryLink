import Darwin
import Foundation
import Network

/// Normalized OS network interface category.
public enum VeryLinkNetKind: String, Sendable, Equatable {
    case offline
    case wifi
    case cellular
    case wired
    case other
}

/// Classification of an OS network path transition (enables optimistic NAT rebind vs hard handover).
public enum VeryLinkNetTransition: Sendable, Equatable {
    case initial
    case sameInterfaceRebind  // Optimistic NAT/IP rebind: probe immediately without tearing down streams
    case interfaceSwitch      // Wi-Fi <-> 5G / Wired handover: reconnect & re-probe immediately
    case wentOffline          // Pause reconnect loops to save battery
    case cameOnline           // Resume & reconnect immediately
}

/// Immutable network change event dispatched down the responsibility chain.
public struct VeryLinkNetEvent: Sendable, Equatable {
    public let kind: VeryLinkNetKind
    public let previousKind: VeryLinkNetKind?
    public let interfaceName: String
    public let supportsIPv4: Bool
    public let supportsIPv6: Bool
    public let isExpensive: Bool
    public let isConstrained: Bool
    public let transition: VeryLinkNetTransition

    public init(
        kind: VeryLinkNetKind,
        previousKind: VeryLinkNetKind?,
        interfaceName: String,
        supportsIPv4: Bool,
        supportsIPv6: Bool,
        isExpensive: Bool,
        isConstrained: Bool,
        transition: VeryLinkNetTransition
    ) {
        self.kind = kind
        self.previousKind = previousKind
        self.interfaceName = interfaceName
        self.supportsIPv4 = supportsIPv4
        self.supportsIPv6 = supportsIPv6
        self.isExpensive = isExpensive
        self.isConstrained = isConstrained
        self.transition = transition
    }
}

/// Chain-of-responsibility return value for each registered network handler.
public enum VeryLinkNetAction: Sendable, Equatable {
    case continueChain  // Pass event to next lower-priority handler
    case handled        // Stop propagation down the chain
}

/// Smart OS network-change monitor (Apple `NWPathMonitor`) with debouncing and an ordered
/// chain of responsibility so SDK transport layers and host apps react within milliseconds
/// to Wi-Fi <-> 5G handovers, NAT rebinding, and offline/online transitions.
@MainActor
public final class VeryLinkNetworkObserver {
    public typealias Handler = @MainActor (VeryLinkNetEvent) -> VeryLinkNetAction

    private struct Entry {
        let id: UUID
        let priority: Int  // Lower number runs first (e.g. 0 = transport core, 50 = app router, 100 = UI)
        let handler: Handler
    }

    private var entries: [Entry] = []
    private var monitor: NWPathMonitor?
    private var wifiMonitor: NWPathMonitor?
    private var cellularMonitor: NWPathMonitor?
    private let queue = DispatchQueue(label: "VeryLink.net.observer", qos: .utility)
    private var debounceTask: Task<Void, Never>?
    private var generation: UInt64 = 0
    private let debounceNS: UInt64

    /* Triple-monitor VPN-piercing state: under full-tunnel NEPacketTunnelProvider VPNs,
     * the default NWPathMonitor often reports `.other` (`utun*`) with both usesInterfaceType(.wifi)
     * and (.cellular) == false. Dedicated `.wifi` and `.cellular` monitors pierce the VPN tunnel. */
    private var defaultSnap: PathSnap?
    private var wifiSatisfied: Bool = false
    private var wifiIface: String = ""
    private var cellularSatisfied: Bool = false
    private var cellularIface: String = ""

    public private(set) var currentEvent: VeryLinkNetEvent?
    public private(set) var isVPNActive: Bool = false
    public var linkKind: VeryLinkNetKind { currentEvent?.kind ?? .offline }

    public init(debounceMS: UInt64 = 250) {
        self.debounceNS = debounceMS * 1_000_000
    }

    isolated deinit {
        stop()
    }

    /// Register a handler in the responsibility chain (lower `priority` runs first).
    @discardableResult
    public func addHandler(priority: Int = 50, _ handler: @escaping Handler) -> UUID {
        let id = UUID()
        entries.append(Entry(id: id, priority: priority, handler: handler))
        entries.sort { $0.priority < $1.priority }
        return id
    }

    public func removeHandler(_ id: UUID) {
        entries.removeAll { $0.id == id }
    }

    public func start() {
        stop()
        generation &+= 1
        let gen = generation

        let defMon = NWPathMonitor()
        defMon.pathUpdateHandler = { [weak self] path in
            let snap = Self.snapshot(path)
            Task { @MainActor [weak self] in
                guard let self, self.generation == gen, self.monitor != nil else { return }
                self.defaultSnap = snap
                self.isVPNActive = snap.vpnActive
                self.scheduleCombinedDispatch(gen: gen)
            }
        }

        let wMon = NWPathMonitor(requiredInterfaceType: .wifi)
        wMon.pathUpdateHandler = { [weak self] path in
            let up = (path.status == .satisfied)
            let iface = path.availableInterfaces.first { $0.type == .wifi }?.name ?? ""
            Task { @MainActor [weak self] in
                guard let self, self.generation == gen, self.monitor != nil else { return }
                self.wifiSatisfied = up
                self.wifiIface = iface
                self.scheduleCombinedDispatch(gen: gen)
            }
        }

        let cMon = NWPathMonitor(requiredInterfaceType: .cellular)
        cMon.pathUpdateHandler = { [weak self] path in
            let up = (path.status == .satisfied)
            let iface = path.availableInterfaces.first { $0.type == .cellular }?.name ?? ""
            Task { @MainActor [weak self] in
                guard let self, self.generation == gen, self.monitor != nil else { return }
                self.cellularSatisfied = up
                self.cellularIface = iface
                self.scheduleCombinedDispatch(gen: gen)
            }
        }

        monitor = defMon
        wifiMonitor = wMon
        cellularMonitor = cMon
        defMon.start(queue: queue)
        wMon.start(queue: queue)
        cMon.start(queue: queue)
    }

    public func stop() {
        generation &+= 1
        monitor?.cancel(); monitor = nil
        wifiMonitor?.cancel(); wifiMonitor = nil
        cellularMonitor?.cancel(); cellularMonitor = nil
        debounceTask?.cancel(); debounceTask = nil
        defaultSnap = nil
        wifiSatisfied = false; wifiIface = ""
        cellularSatisfied = false; cellularIface = ""
    }

    /// VPN-piercing physical medium resolver (unit-testable): when a full-tunnel VPN causes
    /// the default path to report `.other`, dedicated `.wifi`/`.cellular` monitors reveal the
    /// true physical medium underneath.
    public nonisolated static func resolvePhysicalKind(
        defaultKind: VeryLinkNetKind,
        wifiUp: Bool,
        cellularUp: Bool
    ) -> VeryLinkNetKind {
        if defaultKind == .offline && !wifiUp && !cellularUp { return .offline }
        if defaultKind == .wired { return .wired }
        if wifiUp { return .wifi }
        if cellularUp { return .cellular }
        return defaultKind
    }

    /// Inspects active OS interfaces via `getifaddrs` and returns `true` only when a physical
    /// `en*` interface carries an RFC1918 private IPv4 (explicitly excluding cellular `pdp_ip*`
    /// `10.x` CGNAT, VPN `utun*`/`ipsec*`, `bridge*`, `awdl*`, and `llw*`).
    public nonisolated static func hasPhysicalLANIPv4() -> Bool {
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return false }
        defer { freeifaddrs(ifaddr) }
        var cur: UnsafeMutablePointer<ifaddrs>? = first
        while let ptr = cur {
            let ifa = ptr.pointee
            cur = ifa.ifa_next
            let flags = Int32(ifa.ifa_flags)
            guard (flags & (IFF_UP | IFF_RUNNING)) == (IFF_UP | IFF_RUNNING),
                  (flags & IFF_LOOPBACK) == 0,
                  let sa = ifa.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET),
                  let namePtr = ifa.ifa_name else { continue }
            let name = String(cString: namePtr)
            guard name.hasPrefix("en") else { continue }
            let sin = UnsafeRawPointer(sa).assumingMemoryBound(to: sockaddr_in.self).pointee
            let ip = UInt32(bigEndian: sin.sin_addr.s_addr)
            let isPrivate = (ip >> 24 == 10) || (ip >> 20 == 0xac1) || (ip >> 16 == 0xc0a8)
            if isPrivate { return true }
        }
        return false
    }

    /// Pure transition classifier (unit-testable without live NWPath).
    public static func classifyTransition(
        previous: VeryLinkNetEvent?,
        kind: VeryLinkNetKind,
        interfaceName: String
    ) -> VeryLinkNetTransition {
        guard let prev = previous else { return .initial }
        if kind == .offline { return .wentOffline }
        if prev.kind == .offline { return .cameOnline }
        /* Only a real physical medium change (e.g. Wi-Fi <-> Cellular) is an interfaceSwitch.
         * Same-medium interface name changes (e.g. VPN utun flap) are optimistic rebinds. */
        if prev.kind != kind { return .interfaceSwitch }
        return .sameInterfaceRebind
    }

    /// Manually dispatch an event down the chain (useful for unit tests or host-triggered wake events).
    public func dispatch(_ event: VeryLinkNetEvent) {
        currentEvent = event
        for entry in entries {
            if entry.handler(event) == .handled {
                break
            }
        }
    }

    private struct PathSnap: Sendable {
        let kind: VeryLinkNetKind
        let iface: String
        let v4: Bool
        let v6: Bool
        let expensive: Bool
        let constrained: Bool
        let vpnActive: Bool
    }

    private nonisolated static func snapshot(_ path: NWPath) -> PathSnap {
        let vpn = path.availableInterfaces.contains { item in
            item.name.hasPrefix("utun") || item.name.hasPrefix("ipsec") || item.name.hasPrefix("ppp")
        }
        if path.status != .satisfied {
            return PathSnap(kind: .offline, iface: "", v4: false, v6: false,
                            expensive: false, constrained: false, vpnActive: vpn)
        }
        let kind: VeryLinkNetKind
        let matchType: NWInterface.InterfaceType?
        if path.usesInterfaceType(.wifi) { kind = .wifi; matchType = .wifi }
        else if path.usesInterfaceType(.cellular) { kind = .cellular; matchType = .cellular }
        else if path.usesInterfaceType(.wiredEthernet) { kind = .wired; matchType = .wiredEthernet }
        else { kind = .other; matchType = nil }
        /* Pick the physical interface matching `kind` instead of VPN utun/ipsec adapters. */
        let iface = path.availableInterfaces.first { item in
            if let mt = matchType { return item.type == mt }
            return !item.name.hasPrefix("utun") && !item.name.hasPrefix("ipsec")
        }?.name ?? ""
        return PathSnap(
            kind: kind, iface: iface,
            v4: path.supportsIPv4, v6: path.supportsIPv6,
            expensive: path.isExpensive, constrained: path.isConstrained,
            vpnActive: vpn
        )
    }

    private func scheduleCombinedDispatch(gen: UInt64) {
        debounceTask?.cancel()
        debounceTask = Task { @MainActor [weak self] in
            guard let self else { return }
            if self.debounceNS > 0 {
                try? await Task.sleep(nanoseconds: self.debounceNS)
            }
            guard !Task.isCancelled, self.generation == gen, self.monitor != nil else { return }
            let base = self.defaultSnap ?? PathSnap(kind: .offline, iface: "", v4: false, v6: false,
                                                    expensive: false, constrained: false, vpnActive: false)
            let resolvedKind = Self.resolvePhysicalKind(
                defaultKind: base.kind,
                wifiUp: self.wifiSatisfied,
                cellularUp: self.cellularSatisfied
            )
            let resolvedIface: String
            switch resolvedKind {
            case .wifi: resolvedIface = self.wifiIface.isEmpty ? base.iface : self.wifiIface
            case .cellular: resolvedIface = self.cellularIface.isEmpty ? base.iface : self.cellularIface
            default: resolvedIface = base.iface
            }
            if resolvedKind == .offline && self.currentEvent?.kind == .offline { return }
            let transition = Self.classifyTransition(
                previous: self.currentEvent, kind: resolvedKind, interfaceName: resolvedIface
            )
            let ev = VeryLinkNetEvent(
                kind: resolvedKind,
                previousKind: self.currentEvent?.kind,
                interfaceName: resolvedIface,
                supportsIPv4: base.v4,
                supportsIPv6: base.v6,
                isExpensive: base.expensive || resolvedKind == .cellular,
                isConstrained: base.constrained,
                transition: transition
            )
            self.dispatch(ev)
        }
    }
}
