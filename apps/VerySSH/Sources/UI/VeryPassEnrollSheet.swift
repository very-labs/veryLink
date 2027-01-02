import SwiftUI
import VeryPass

struct VeryPassEnrollSheet: View {
    @Environment(\.dismiss) private var dismiss
    @StateObject private var discovery = VeryPassDiscovery()
    @State private var inviteText: String = ""
    @State private var username: String = "admin"
    @State private var serviceName: String = "home/admin/ssh"
    @State private var statusText: String?
    @State private var isWorking = false
    @State private var pendingGateway: VeryPassDiscoveredGateway?

    let onHostAdded: (SSHHostProfile) -> Void

    var body: some View {
        NavigationStack {
            Form {
                Section("局域网自动发现（点击网关一键确认授权并同步中继）") {
                    if discovery.gateways.isEmpty {
                        HStack(spacing: 8) {
                            ProgressView()
                            Text("正在扫描局域网 _verylink._tcp 网关...")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    } else {
                        ForEach(discovery.gateways) { gw in
                            Button {
                                pendingGateway = gw
                            } label: {
                                HStack {
                                    Image(systemName: "bonjour")
                                        .foregroundStyle(.green)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(gw.name.isEmpty ? gw.host : gw.name)
                                            .font(.headline)
                                            .foregroundStyle(.primary)
                                        Text("\(gw.host):\(gw.port) · \((gw.gatewayID ?? "未广播ID").prefix(12))...")
                                            .font(.caption.monospaced())
                                            .foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    if isWorking && pendingGateway?.id == gw.id {
                                        ProgressView()
                                    } else {
                                        Text("接入")
                                            .font(.caption.bold())
                                            .foregroundStyle(SwiftUI.Color.accentColor)
                                    }
                                }
                            }
                            .disabled(isWorking)
                        }
                    }
                    HStack {
                        Text("默认用户名").font(.caption).foregroundStyle(.secondary)
                        TextField("admin", text: $username)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .multilineTextAlignment(.trailing)
                    }
                    HStack {
                        Text("目标服务名").font(.caption).foregroundStyle(.secondary)
                        TextField("home/admin/ssh", text: $serviceName)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .multilineTextAlignment(.trailing)
                    }
                }

                Section("或粘贴 VeryPass 邀请链接（verypass://...）") {
                    TextField("粘贴 verypass://... 邀请链接", text: $inviteText)
                        .font(.caption.monospaced())
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    Button {
                        enrollInvite()
                    } label: {
                        if isWorking {
                            ProgressView()
                        } else {
                            Label("配对并添加 SSH 主机", systemImage: "checkmark.seal.fill")
                        }
                    }
                    .disabled(inviteText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || isWorking)
                }

                if let statusText {
                    Section("状态") {
                        Text(statusText)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            .navigationTitle("扫描局域网 / VeryPass 接入")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("关闭") { dismiss() }
                }
            }
            .confirmationDialog(
                "确认接入此 veryLink 网关？",
                isPresented: Binding(
                    get: { pendingGateway != nil },
                    set: { if !$0 { pendingGateway = nil } }
                ),
                titleVisibility: .visible
            ) {
                if let gw = pendingGateway {
                    Button("确认授权并自动同步中继与 IPv6") {
                        adoptDiscoveredGateway(gw)
                    }
                    Button("取消", role: .cancel) { pendingGateway = nil }
                }
            } message: {
                if let gw = pendingGateway {
                    Text("将使用本机共享 VeryPass 身份连接 \(gw.name.isEmpty ? gw.host : gw.name)（\(gw.host):\(gw.port)），自动同步主/备中继与公网 IPv6，无需手填任何 ID。")
                }
            }
            .onAppear { discovery.startScan() }
            .onDisappear { discovery.stopScan() }
        }
    }

    private func adoptDiscoveredGateway(_ gw: VeryPassDiscoveredGateway) {
        let gwID = gw.gatewayID ?? ""
        guard gwID.count == 64 else {
            statusText = "该网关未广播完整 64 位 ID，请使用 verypass:// 邀请链接接入。"
            return
        }
        isWorking = true
        statusText = "正在验证共享 VeryPass 授权并同步中继与公网 IPv6..."
        Task {
            do {
                let synced = try await VeryLinkTunnelBridge.syncGatewayMetadata(
                    gatewayID: gwID,
                    lanHost: gw.host,
                    lanPort: gw.port
                )
                let directHost = synced.direct?.host.isEmpty == false ? synced.direct!.host : gw.host
                let directPort = synced.direct?.tcpPort ?? gw.port
                let baseUser = username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "admin" : username.trimmingCharacters(in: .whitespacesAndNewlines)
                let profiles: [SSHHostProfile] = synced.sshServices.map { svc in
                    let shortName: String
                    let inferredUser: String
                    if svc == "home/admin/ssh" {
                        shortName = gw.name.isEmpty ? "Home NAS" : gw.name
                        inferredUser = baseUser
                    } else {
                        let tail = svc.split(separator: "/").last.map(String.init) ?? svc
                        shortName = tail.capitalized
                        inferredUser = tail.lowercased().contains("mac") ? "user" : baseUser
                    }
                    return SSHHostProfile(
                        name: shortName,
                        username: inferredUser,
                        transportMode: .veryLinkGateway,
                        authMode: .ed25519Key,
                        gatewayID: gwID,
                        serviceName: svc,
                        directHost: directHost,
                        directPort: directPort,
                        extraRelays: synced.relays
                    )
                }
                await MainActor.run {
                    statusText = "已自动导入 \(profiles.count) 台主机、\(synced.relays.count) 条中继" + (synced.direct != nil ? " + 公网 IPv6" : "")
                    isWorking = false
                    pendingGateway = nil
                    for p in profiles { onHostAdded(p) }
                    dismiss()
                }
            } catch {
                // Fallback: save LAN gateway profile even if relay metadata sync failed
                let profile = SSHHostProfile(
                    name: gw.name.isEmpty ? "Home NAS" : gw.name,
                    username: username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "admin" : username.trimmingCharacters(in: .whitespacesAndNewlines),
                    transportMode: .veryLinkGateway,
                    authMode: .ed25519Key,
                    gatewayID: gwID,
                    serviceName: serviceName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "home/admin/ssh" : serviceName.trimmingCharacters(in: .whitespacesAndNewlines),
                    directHost: gw.host,
                    directPort: gw.port
                )
                await MainActor.run {
                    statusText = "已按局域网地址添加（同步中继失败：\(error.localizedDescription)）"
                    isWorking = false
                    pendingGateway = nil
                    onHostAdded(profile)
                    dismiss()
                }
            }
        }
    }

    private func enrollInvite() {
        let raw = inviteText.trimmingCharacters(in: .whitespacesAndNewlines)
        isWorking = true
        statusText = "正在解析邀请并完成双向认证..."
        Task {
            do {
                guard let invite = try VeryPassInvite.parse(raw) else {
                    await MainActor.run {
                        statusText = "无法识别邀请格式（需 verypass://...）"
                        isWorking = false
                    }
                    return
                }
                let receipt = try await VeryPassWallet.shared.enroll(invite)
                let synced = try? await VeryLinkTunnelBridge.syncGatewayMetadata(
                    gatewayID: invite.gateway,
                    lanHost: invite.host,
                    lanPort: invite.port
                )
                let profile = SSHHostProfile(
                    name: invite.service,
                    username: username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "admin" : username.trimmingCharacters(in: .whitespacesAndNewlines),
                    transportMode: .veryLinkGateway,
                    authMode: .ed25519Key,
                    gatewayID: invite.gateway,
                    serviceName: invite.service,
                    directHost: synced?.direct?.host ?? invite.host,
                    directPort: synced?.direct?.tcpPort ?? invite.port,
                    extraRelays: synced?.relays ?? []
                )
                await MainActor.run {
                    statusText = "配对成功（设备公钥 \(receipt.device.prefix(12))...）"
                    isWorking = false
                    onHostAdded(profile)
                    dismiss()
                }
            } catch {
                await MainActor.run {
                    statusText = "配对失败：\(error.localizedDescription)"
                    isWorking = false
                }
            }
        }
    }
}
