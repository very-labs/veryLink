import SwiftUI

struct HostEditorSheet: View {
    @Environment(\.dismiss) private var dismiss

    @State private var id: UUID
    @State private var name: String
    @State private var username: String
    @State private var transportMode: SSHTransportMode
    @State private var authMode: SSHAuthMode

    @State private var host: String
    @State private var portText: String

    @State private var gatewayID: String
    @State private var serviceName: String
    @State private var directHost: String
    @State private var directPortText: String
    @State private var relayHost: String
    @State private var relayPortText: String
    @State private var relayID: String
    @State private var entryRoute: String
    @State private var passwordText: String

    let onSave: (SSHHostProfile, String?) -> Void

    init(existing: SSHHostProfile?, onSave: @escaping (SSHHostProfile, String?) -> Void) {
        let p = existing ?? SSHHostProfile(name: "")
        _id = State(initialValue: p.id)
        _name = State(initialValue: p.name)
        _username = State(initialValue: p.username)
        _transportMode = State(initialValue: p.transportMode)
        _authMode = State(initialValue: p.authMode)
        _host = State(initialValue: p.host)
        _portText = State(initialValue: String(p.port))
        _gatewayID = State(initialValue: p.gatewayID)
        _serviceName = State(initialValue: p.serviceName)
        _directHost = State(initialValue: p.directHost)
        _directPortText = State(initialValue: String(p.directPort))
        _relayHost = State(initialValue: p.relayHost)
        _relayPortText = State(initialValue: String(p.relayPort))
        _relayID = State(initialValue: p.relayID)
        _entryRoute = State(initialValue: p.entryRoute)
        _passwordText = State(initialValue: existing.flatMap { SSHKeyStore.loadPassword(for: $0.id) } ?? "")
        self.onSave = onSave
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("基本信息") {
                    TextField("名称（如 家里 NAS）", text: $name)
                    TextField("用户名（如 admin / root）", text: $username)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    Picker("传输方式", selection: $transportMode) {
                        ForEach(SSHTransportMode.allCases) { m in
                            Text(m.rawValue).tag(m)
                        }
                    }
                    Picker("认证方式", selection: $authMode) {
                        ForEach(SSHAuthMode.allCases) { a in
                            Text(a.rawValue).tag(a)
                        }
                    }
                    if authMode == .password {
                        SecureField("登录口令（存入本机 Keychain）", text: $passwordText)
                    }
                }

                if transportMode == .directTCP {
                    Section("直连地址") {
                        TextField("主机 IP 或域名", text: $host)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        TextField("端口（默认 22）", text: $portText)
                            .keyboardType(.numberPad)
                    }
                } else {
                    Section("veryLink 网关与服务") {
                        TextField("64 位网关 ID (GATEWAY_ID)", text: $gatewayID)
                            .font(.caption.monospaced())
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        TextField("服务名（如 home/admin/ssh）", text: $serviceName)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    }
                    if transportMode == .veryLinkGateway {
                        Section("直连候选（可选，局域网或公网 IPv6）") {
                            TextField("直连 IP（如 192.168.1.10 或 2001:db8:...）", text: $directHost)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                            TextField("端口（默认 17033）", text: $directPortText)
                                .keyboardType(.numberPad)
                        }
                    }
                    Section("单层中继候选（如自建公网中继）") {
                        TextField("中继地址（如 203.0.113.10）", text: $relayHost)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        TextField("中继端口（默认 17021）", text: $relayPortText)
                            .keyboardType(.numberPad)
                        TextField("64 位中继 ID (RELAY_ID)", text: $relayID)
                            .font(.caption.monospaced())
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        TextField("入口路由（如 home/mobile/entry）", text: $entryRoute)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    }
                }
            }
            .navigationTitle(name.isEmpty ? "新建主机" : "编辑主机")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") {
                        let profile = SSHHostProfile(
                            id: id,
                            name: name.trimmingCharacters(in: .whitespacesAndNewlines),
                            username: username.trimmingCharacters(in: .whitespacesAndNewlines),
                            transportMode: transportMode,
                            authMode: authMode,
                            host: host.trimmingCharacters(in: .whitespacesAndNewlines),
                            port: UInt16(portText) ?? 22,
                            gatewayID: gatewayID.trimmingCharacters(in: .whitespacesAndNewlines),
                            serviceName: serviceName.trimmingCharacters(in: .whitespacesAndNewlines),
                            directHost: directHost.trimmingCharacters(in: .whitespacesAndNewlines),
                            directPort: UInt16(directPortText) ?? 17033,
                            relayHost: relayHost.trimmingCharacters(in: .whitespacesAndNewlines),
                            relayPort: UInt16(relayPortText) ?? 17021,
                            relayID: relayID.trimmingCharacters(in: .whitespacesAndNewlines),
                            entryRoute: entryRoute.trimmingCharacters(in: .whitespacesAndNewlines)
                        )
                        onSave(profile, authMode == .password ? passwordText : nil)
                        dismiss()
                    }
                    .disabled(name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ||
                              username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
    }
}
