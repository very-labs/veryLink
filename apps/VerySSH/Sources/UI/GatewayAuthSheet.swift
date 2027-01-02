import SwiftUI
import UIKit
import VeryPass

/// Built-in authorization control panel for veryLink SSH services (view grants, issue 1-time invite, revoke device).
struct GatewayAuthSheet: View {
    let hosts: [SSHHostProfile]
    @Environment(\.dismiss) private var dismiss

    @State private var selectedGatewayID: String = ""
    @State private var lanHost: String = "192.168.1.10"
    @State private var lanPort: UInt16 = 17033
    @State private var grantsByService: [String: [VeryPassGrant]] = [:]
    @State private var isLoading = false
    @State private var statusText: String?
    @State private var issuedInviteURL: String?

    private var vlinkGateways: [(id: String, name: String, host: String, port: UInt16, services: [String])] {
        let grouped = Dictionary(grouping: hosts.filter { !$0.gatewayID.isEmpty }, by: \.gatewayID)
        return grouped.map { gid, list in
            let first = list[0]
            return (
                id: gid,
                name: first.name,
                host: first.directHost.isEmpty ? "192.168.1.10" : first.directHost,
                port: first.directPort > 0 ? first.directPort : 17033,
                services: Array(Set(list.map(\.serviceName))).sorted()
            )
        }.sorted { $0.name < $1.name }
    }

    var body: some View {
        NavigationStack {
            Form {
                if vlinkGateways.isEmpty {
                    Text("请先通过「扫描局域网」接入至少一台 veryLink 网关主机。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    Section("网关授权管理") {
                        Picker("选择网关", selection: $selectedGatewayID) {
                            ForEach(vlinkGateways, id: \.id) { gw in
                                Text("\(gw.name) (\(gw.id.prefix(10))...)").tag(gw.id)
                            }
                        }
                        Button {
                            loadGrants()
                        } label: {
                            if isLoading {
                                ProgressView()
                            } else {
                                Label("刷新各 SSH 服务已授权设备", systemImage: "arrow.clockwise")
                            }
                        }
                    }

                    ForEach(grantsByService.keys.sorted(), id: \.self) { svc in
                        Section(svc) {
                            let list = grantsByService[svc] ?? []
                            if list.isEmpty {
                                Text("暂无已授权设备").font(.caption).foregroundStyle(.secondary)
                            } else {
                                ForEach(list) { grant in
                                    grantRow(grant: grant, service: svc)
                                }
                            }
                            Button {
                                issueInvite(for: svc)
                            } label: {
                                Label("签发一次性授权邀请（120 秒有效）", systemImage: "qrcode")
                                    .font(.caption)
                            }
                        }
                    }

                    if let url = issuedInviteURL {
                        Section("最新一次性邀请链接") {
                            Text(url).font(.caption2.monospaced()).textSelection(.enabled)
                            Button("复制邀请链接") {
                                UIPasteboard.general.string = url
                                statusText = "已复制一次性邀请链接"
                            }
                        }
                    }

                    if let statusText {
                        Section("状态") {
                            Text(statusText).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }
            }
            .navigationTitle("SSH 授权控制")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("完成") { dismiss() }
                }
            }
            .onAppear {
                if selectedGatewayID.isEmpty, let first = vlinkGateways.first {
                    selectedGatewayID = first.id
                    lanHost = first.host
                    lanPort = first.port
                    loadGrants()
                }
            }
        }
    }

    @ViewBuilder
    private func grantRow(grant: VeryPassGrant, service: String) -> some View {
        let devLabel = String(grant.device.prefix(16)) + "..."
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text(devLabel).font(.caption.monospaced())
                Text(service).font(.caption2).foregroundStyle(.secondary)
            }
            Spacer()
            Button("吊销", role: .destructive) {
                revoke(deviceKey: grant.device, service: service)
            }
            .buttonStyle(.bordered)
            .controlSize(.mini)
        }
    }

    private func loadGrants() {
        guard let gw = vlinkGateways.first(where: { $0.id == selectedGatewayID }) else { return }
        isLoading = true
        statusText = "正在查询网关授权..."
        Task {
            do {
                let result: [String: [VeryPassGrant]] = try await VeryPassDataIdentity.shared.withDataHome(gatewayID: gw.id) { tempHome in
                    let target = VeryPassAdminTarget(
                        host: VeryLinkTunnelBridge.resolveNumericIP(gw.host),
                        port: gw.port,
                        gatewayID: gw.id,
                        adminHomePath: tempHome
                    )
                    let client = VeryPassAdminClient(target: target)
                    return try await client.listGrantsBatch(gw.services)
                }
                await MainActor.run {
                    grantsByService = result
                    statusText = "已刷新 \(gw.services.count) 个 SSH 服务的授权列表"
                    isLoading = false
                }
            } catch {
                await MainActor.run {
                    statusText = "查询失败（需管理员权限或局域网可达）：\(error.localizedDescription)"
                    isLoading = false
                }
            }
        }
    }

    private func issueInvite(for service: String) {
        guard let gw = vlinkGateways.first(where: { $0.id == selectedGatewayID }) else { return }
        statusText = "正在签发 \(service) 邀请..."
        Task {
            do {
                let invite = try await VeryPassDataIdentity.shared.withDataHome(gatewayID: gw.id) { tempHome in
                    let target = VeryPassAdminTarget(
                        host: VeryLinkTunnelBridge.resolveNumericIP(gw.host),
                        port: gw.port,
                        gatewayID: gw.id,
                        adminHomePath: tempHome
                    )
                    let client = VeryPassAdminClient(target: target)
                    return try await client.issueInvite(service)
                }
                await MainActor.run {
                    issuedInviteURL = invite.payload
                    statusText = "已为 \(service) 签发一次性邀请"
                }
            } catch {
                await MainActor.run {
                    statusText = "签发失败：\(error.localizedDescription)"
                }
            }
        }
    }

    private func revoke(deviceKey: String, service: String) {
        guard let gw = vlinkGateways.first(where: { $0.id == selectedGatewayID }) else { return }
        statusText = "正在吊销 \(deviceKey.prefix(10))... 对 \(service) 的授权..."
        Task {
            do {
                try await VeryPassDataIdentity.shared.withDataHome(gatewayID: gw.id) { tempHome in
                    let target = VeryPassAdminTarget(
                        host: VeryLinkTunnelBridge.resolveNumericIP(gw.host),
                        port: gw.port,
                        gatewayID: gw.id,
                        adminHomePath: tempHome
                    )
                    let client = VeryPassAdminClient(target: target)
                    try await client.revoke(deviceKey: deviceKey, service: service)
                }
                await MainActor.run {
                    statusText = "已吊销授权"
                    loadGrants()
                }
            } catch {
                await MainActor.run {
                    statusText = "吊销失败：\(error.localizedDescription)"
                }
            }
        }
    }
}
