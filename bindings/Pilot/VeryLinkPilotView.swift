#if os(iOS)
import SwiftUI
@_spi(Pilot) import VeryPass

/// Explicit one-shot comparison. No app connection or credential is passed to the SDK.
@MainActor public struct VeryLinkPilotView: View {
    @Environment(\.scenePhase) private var phase
    @State private var address: String
    @State private var gateway = ""
    @State private var host = ""
    @State private var port = ""
    @State private var service = ""
    @State private var invitation = ""
    @State private var pending: VeryPassInvite?
    @State private var notice = ""
    @State private var run: Task<Void, Never>?
    @State private var resultA = "—"
    @State private var resultB = "—"
    private let scanInvites: Bool
    @State private var advanced = false
    // No invite, ticket, pairing text or business URL in the saved record.
    private static var savedURL: URL { URL.applicationSupportDirectory.appending(path: "VeryPass/last-pilot.json") }
    private static var last: PilotTarget?

    public static func rememberEnrollment(_ invite: VeryPassInvite) {
        last = PilotTarget(gateway: invite.gateway, host: invite.host, service: invite.service, port: invite.port)
    }

    public init(baseline: URL? = nil, scanInvites: Bool = false) {
        self.scanInvites = scanInvites
        _address = State(initialValue: baseline.flatMap { PilotOrigin($0.absoluteString)?.url.absoluteString } ?? "")
        var previous = Self.last
        if scanInvites, previous == nil, let data = try? Data(contentsOf: Self.savedURL),
           let stored = try? JSONDecoder().decode(PilotTarget.self, from: data), stored.valid,
           (try? VeryPassWallet.shared.enrolledHome(stored.gateway)) != nil { previous = stored }
        if let target = previous {
            _gateway = State(initialValue: target.gateway); _host = State(initialValue: target.host)
            _port = State(initialValue: String(target.port)); _service = State(initialValue: target.service)
        }
    }

    private var target: PilotTarget {
        PilotTarget(gateway: gateway, host: host, service: service, port: UInt16(port) ?? 0)
    }

    public var body: some View {
        Form {
            if let invite = pending {
                Section("确认登记到这台 NAS？") {
                    LabeledContent("服务", value: invite.service)
                    LabeledContent("网关", value: "\(invite.host):\(String(invite.port))")
                    Text("请与 NAS 管理页核对网关公钥").font(.footnote)
                    Text(invite.gateway).font(.caption.monospaced()).textSelection(.enabled)
                    if invite.dshURL != nil { Text("仅登记 NAS，忽略附带的 DSH 配对链接。") }
                    Button("已核对，登记本设备") { enroll(invite) }.buttonStyle(.borderedProminent)
                    Button("取消", role: .cancel) { pending = nil; notice = "" }
                }
            } else {
                if scanInvites && !target.valid { scanSection }
                if !notice.isEmpty { Section { Text(notice).foregroundStyle(.secondary) } }
                if target.valid {
                    Section("当前服务") {
                        Label(service, systemImage: "externaldrive.connected.to.line.below")
                        LabeledContent("网关", value: "\(host):\(port)")
                    }
                    Section {
                        TextField("原业务地址，如 http://nas.local:8080", text: $address).keyboardType(.URL)
                            .disabled(run != nil)
                        Button(run == nil ? "运行一次对照" : "正在处理…") { compare() }
                            .disabled(run != nil || PilotOrigin(address) == nil)
                            .accessibilityIdentifier("verylink-pilot-run")
                        LabeledContent("A · 原地址", value: resultA)
                        LabeledContent("B · veryLink", value: resultB)
                    } header: { Text("对比同一服务 · 不改变当前连接") } footer: {
                        Text(PilotOrigin(address) == nil ? "请先连接原业务或填写原 HTTP 地址。" : "两路只请求根路径，不带登录信息。B 经 Wi-Fi 访问 HTTP 后端，耗时包含建连；401、405 只说明收到了响应。")
                    }
                }
                if scanInvites && target.valid { scanSection }
                Section {
                    DisclosureGroup("手动配置与粘贴邀请", isExpanded: $advanced) {
                        SecureField("粘贴 NAS 单次邀请 JSON", text: $invitation)
                        Button("查看邀请，不发送") { review(invitation) }.disabled(invitation.isEmpty)
                        TextField("NAS 网关公钥（64 位）", text: $gateway)
                        TextField("网关私网 IP 或名称.local", text: $host)
                        TextField("vlinkd TCP 端口", text: $port).keyboardType(.numberPad)
                        TextField("已授权的服务名", text: $service)
                    }
                }.disabled(run != nil)
            }
        }
        .autocorrectionDisabled().textInputAutocapitalization(.never)
        .navigationTitle("veryLink 对照").navigationBarTitleDisplayMode(.inline)
        .onDisappear { stop() }
        .onChange(of: phase) { _, p in if p == .background { stop() } }
    }

    private var scanSection: some View {
        Section {
            InviteScanner(receive: review)
        } header: { Text(target.valid ? "更换服务" : "连接家庭 NAS") } footer: {
            Text("在 NAS 管理页选择目标服务，点「生成一次性邀请」。扫码只预览，确认后才会登记。")
        }.disabled(run != nil)
    }

    private func review(_ text: String) {
        guard phase != .background, run == nil else { return }
        invitation = ""; advanced = false
        pending = try? VeryPassInvite.parse(text)
        notice = pending == nil ? "不是有效的 NAS 邀请码，请在管理页重新生成。" : ""
    }

    private func stop() {
        invitation = ""; pending = nil
        if run != nil { run?.cancel(); notice = "已停止。若正在登记，请先核对 NAS 授权，勿自动重试。" }
    }

    private func enroll(_ invite: VeryPassInvite) {
        pending = nil; notice = "正在登记…"
        run = Task { @MainActor in
            defer { run = nil }
            do {
                let receipt = try await VeryPassWallet.shared.enroll(invite)
                guard !Task.isCancelled else { return }
                Self.rememberEnrollment(invite)
                host = invite.host; service = invite.service; port = String(invite.port); gateway = invite.gateway
                resultA = "—"; resultB = "—"
                notice = receipt.alreadyGranted ? "已有授权，请取消 NAS 上未用的邀请。" : "已登记。请确认原地址，再运行对照。"
                if scanInvites {
                    do { try JSONEncoder().encode(target).write(to: Self.savedURL, options: [.atomic, .completeFileProtection]) }
                    catch { notice += " 本次配置未能保存到本机。" }
                }
            } catch { if !Task.isCancelled { notice = "登记未确认，请检查 NAS 授权后再操作。" } }
        }
    }

    private func compare() {
        guard let origin = PilotOrigin(address) else { return }
        let snapshot = target
        invitation = ""; address = origin.url.absoluteString; notice = ""; resultA = "—"; resultB = "—"
        run = Task { @MainActor in
            defer { run = nil }
            async let a = try? PilotProbe.baseline(origin)
            do {
                let home = try VeryPassWallet.shared.enrolledHome(snapshot.gateway)
                let sample = try await PilotProbe.direct(snapshot, origin: origin, home: home)
                if !Task.isCancelled { resultB = sample.summary }
            } catch {
                if !Task.isCancelled {
                    resultB = "失败"
                    notice = (error as? PilotFailure)?.rawValue ?? (error is VeryPassError ? PilotFailure.enrollment.rawValue : PilotFailure.connection.rawValue)
                }
            }
            let first = await a
            if !Task.isCancelled { resultA = first?.summary ?? "失败" }
        }
    }
}
#endif
