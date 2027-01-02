import SwiftUI
import VeryPass

struct HostListView: View {
    @Bindable var store: HostStore
    @State private var activeHost: SSHHostProfile?
    @State private var editingHost: SSHHostProfile?
    @State private var showAddHost = false
    @State private var showKeys = false
    @State private var showEnroll = false
    @State private var showAuthControl = false

    var body: some View {
        NavigationStack {
            Group {
                if store.hosts.isEmpty {
                    ContentUnavailableView {
                        Label("暂无 SSH 主机", systemImage: "terminal")
                    } description: {
                        Text("添加家里 NAS（经 veryLink 网关 / 自建公网中继）或公网直连主机即可一键开启终端。")
                    } actions: {
                        Button("添加主机") { showAddHost = true }
                            .buttonStyle(.borderedProminent)
                        Button("VeryPass 扫码/邀请导入") { showEnroll = true }
                            .buttonStyle(.bordered)
                    }
                } else {
                    List {
                        let vlinkHosts = store.hosts.filter { $0.transportMode != .directTCP }
                        let directHosts = store.hosts.filter { $0.transportMode == .directTCP }

                        if !vlinkHosts.isEmpty {
                            Section("veryLink 加密主机") {
                                ForEach(vlinkHosts) { host in
                                    hostRow(host)
                                }
                            }
                        }
                        if !directHosts.isEmpty {
                            Section("直连 SSH 主机") {
                                ForEach(directHosts) { host in
                                    hostRow(host)
                                }
                            }
                        }
                    }
                }
            }
            .navigationTitle("VerySSH")
            .toolbar {
                ToolbarItemGroup(placement: .topBarTrailing) {
                    Button { showAuthControl = true } label: {
                        Image(systemName: "checkmark.shield")
                    }
                    .accessibilityLabel("授权控制")

                    Button { showEnroll = true } label: {
                        Image(systemName: "qrcode.viewfinder")
                    }
                    .accessibilityLabel("VeryPass 配对")

                    Button { showKeys = true } label: {
                        Image(systemName: "key.fill")
                    }
                    .accessibilityLabel("SSH 密钥")

                    Button { showAddHost = true } label: {
                        Image(systemName: "plus")
                    }
                    .accessibilityLabel("添加主机")
                }
            }
            .navigationDestination(item: $activeHost) { host in
                TerminalScreen(profile: host)
            }
            .sheet(isPresented: $showAddHost) {
                HostEditorSheet(existing: nil) { profile, pw in
                    store.upsert(profile)
                    if profile.authMode == .password, let pw {
                        try? SSHKeyStore.savePassword(pw, for: profile.id)
                    }
                }
            }
            .sheet(item: $editingHost) { host in
                HostEditorSheet(existing: host) { profile, pw in
                    store.upsert(profile)
                    if profile.authMode == .password, let pw {
                        try? SSHKeyStore.savePassword(pw, for: profile.id)
                    }
                }
            }
            .sheet(isPresented: $showKeys) {
                KeyManagerSheet()
            }
            .sheet(isPresented: $showEnroll) {
                VeryPassEnrollSheet { discoveredProfile in
                    store.upsert(discoveredProfile)
                }
            }
            .sheet(isPresented: $showAuthControl) {
                GatewayAuthSheet(hosts: store.hosts)
            }
        }
    }

    @ViewBuilder
    private func hostRow(_ host: SSHHostProfile) -> some View {
        Button {
            activeHost = host
        } label: {
            HStack(spacing: 12) {
                Image(systemName: host.transportMode == .directTCP ? "network" : "lock.shield.fill")
                    .font(.title3)
                    .foregroundStyle(host.transportMode == .directTCP ? .blue : .green)
                    .frame(width: 28)
                VStack(alignment: .leading, spacing: 3) {
                    Text(host.name)
                        .font(.headline)
                        .foregroundStyle(.primary)
                    Text(host.subtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                Spacer()
                Text(host.transportMode.rawValue)
                    .font(.caption2)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(.quaternary, in: Capsule())
                    .foregroundStyle(.secondary)
            }
            .padding(.vertical, 4)
        }
        .swipeActions(edge: .trailing) {
            Button(role: .destructive) {
                store.delete(id: host.id)
            } label: {
                Label("删除", systemImage: "trash")
            }
            Button {
                editingHost = host
            } label: {
                Label("编辑", systemImage: "pencil")
            }
            .tint(.orange)
        }
    }
}
