import Foundation

/// A logical user/device principal with human-readable label and granted services.
public struct VeryPassPrincipal: Identifiable, Hashable, Sendable, Codable {
    public var id: String { deviceKey }
    public let deviceKey: String
    public var label: String
    public var services: Set<String>

    public init(deviceKey: String, label: String = "", services: Set<String> = []) {
        self.deviceKey = deviceKey
        self.label = label.isEmpty ? String(deviceKey.prefix(12)) : label
        self.services = services
    }
}

/// Aggregated User/Device × Service access-control matrix built on top of `vlinkd`'s native grants.
public struct VeryPassAccessMatrix: Sendable, Hashable {
    public let services: [VeryPassServiceInfo]
    public let principals: [VeryPassPrincipal]
    public let grantsByService: [String: [VeryPassGrant]]

    public init(
        services: [VeryPassServiceInfo],
        grantsByService: [String: [VeryPassGrant]],
        deviceLabels: [String: String] = [:]
    ) {
        self.services = services
        self.grantsByService = grantsByService

        var byDevice: [String: Set<String>] = [:]
        for (svc, list) in grantsByService {
            for g in list {
                byDevice[g.device, default: []].insert(svc)
            }
        }
        for k in deviceLabels.keys where byDevice[k] == nil {
            byDevice[k] = []
        }
        self.principals = byDevice.keys.sorted().map { key in
            VeryPassPrincipal(
                deviceKey: key,
                label: deviceLabels[key] ?? "",
                services: byDevice[key] ?? []
            )
        }
    }

    /// Fetch live services and per-service grants from `vlinkd` using batched sessions.
    public static func load(
        using client: VeryPassAdminClient,
        deviceLabels: [String: String] = [:]
    ) async throws -> VeryPassAccessMatrix {
        let svcs = try await client.listServices()
        let map = try await client.listGrantsBatch(svcs.map(\.service))
        return VeryPassAccessMatrix(services: svcs, grantsByService: map, deviceLabels: deviceLabels)
    }

    public func hasAccess(deviceKey: String, service: String) -> Bool {
        principals.first(where: { $0.deviceKey == deviceKey })?.services.contains(service) ?? false
    }

    public func services(forDevice deviceKey: String) -> [String] {
        (principals.first(where: { $0.deviceKey == deviceKey })?.services ?? []).sorted()
    }

    public func devices(forService service: String) -> [VeryPassPrincipal] {
        principals.filter { $0.services.contains(service) }
    }

    /// Compute exact revoke/invite actions needed to reconcile `desired[deviceKey] = Set<service>`.
    public func diff(desired: [String: Set<String>]) -> (
        toRevoke: [(device: String, service: String)],
        toGrantViaInvite: [(device: String, service: String)]
    ) {
        var toRevoke: [(String, String)] = []
        var toGrant: [(String, String)] = []
        let allDevices = Set(principals.map(\.deviceKey)).union(desired.keys).sorted()
        for dev in allDevices {
            let cur = principals.first(where: { $0.deviceKey == dev })?.services ?? []
            let want = desired[dev] ?? []
            for svc in cur.subtracting(want).sorted() {
                toRevoke.append((dev, svc))
            }
            for svc in want.subtracting(cur).sorted() {
                toGrant.append((dev, svc))
            }
        }
        return (toRevoke, toGrant)
    }
}
