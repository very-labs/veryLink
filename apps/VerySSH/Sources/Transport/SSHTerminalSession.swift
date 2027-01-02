import Citadel
import CryptoKit
import Foundation
import NIO
import NIOSSH
import Observation

public enum SSHSessionState: Equatable, Sendable {
    case idle
    case connecting(String)
    case connected(String)
    case disconnected(String?)
}

@MainActor
@Observable
public final class SSHTerminalSession {
    public private(set) var state: SSHSessionState = .idle
    public private(set) var transportLabel: String = ""
    public var onOutput: ((ArraySlice<UInt8>) -> Void)?

    private let bridge = VeryLinkTunnelBridge()
    private var client: SSHClient?
    private var ptyTask: Task<Void, Never>?
    private var stdinWriter: TTYStdinWriter?
    private var cols: Int = 80
    private var rows: Int = 24
    private var activeProfile: SSHHostProfile?

    public init() {}

    public func connect(profile: SSHHostProfile) {
        disconnect(reason: nil)
        activeProfile = profile
        state = .connecting("正在建立隧道...")
        ptyTask = Task { [weak self] in
            guard let self else { return }
            do {
                let endpoint = try await self.bridge.open(for: profile)
                guard !Task.isCancelled else { return }
                self.transportLabel = endpoint.transportLabel
                self.state = .connecting("正在进行 SSH 认证 (\(endpoint.transportLabel))...")

                let auth = try self.makeAuthMethod(for: profile)
                let sshClient = try await SSHClient.connect(
                    host: endpoint.host,
                    port: endpoint.port,
                    authenticationMethod: auth,
                    hostKeyValidator: .acceptAnything(),
                    reconnect: .never
                )
                guard !Task.isCancelled else {
                    try? await sshClient.close()
                    return
                }
                self.client = sshClient
                self.state = .connected(endpoint.transportLabel)

                let ptyReq = SSHChannelRequestEvent.PseudoTerminalRequest(
                    wantReply: true,
                    term: "xterm-256color",
                    terminalCharacterWidth: self.cols,
                    terminalRowHeight: self.rows,
                    terminalPixelWidth: 0,
                    terminalPixelHeight: 0,
                    terminalModes: SSHTerminalModes([:])
                )

                try await sshClient.withPTY(ptyReq) { inbound, outbound in
                    await MainActor.run {
                        self.stdinWriter = outbound
                    }
                    for try await event in inbound {
                        if Task.isCancelled { break }
                        switch event {
                        case .stdout(var buf), .stderr(var buf):
                            if let bytes = buf.readBytes(length: buf.readableBytes), !bytes.isEmpty {
                                await MainActor.run {
                                    self.onOutput?(bytes[...])
                                }
                            }
                        }
                    }
                }
                self.cleanupRuntime()
                if case .connected = self.state {
                    self.state = .disconnected("会话已结束")
                }
            } catch {
                self.cleanupRuntime()
                if !Task.isCancelled {
                    self.state = .disconnected(error.localizedDescription)
                }
            }
        }
    }

    public func reconnect() {
        guard let profile = activeProfile else { return }
        connect(profile: profile)
    }

    public func send(_ data: Data) {
        guard let writer = stdinWriter, !data.isEmpty else { return }
        var buf = ByteBufferAllocator().buffer(capacity: data.count)
        buf.writeBytes(data)
        Task {
            try? await writer.write(buf)
        }
    }

    public func resize(cols: Int, rows: Int) {
        guard cols > 0, rows > 0 else { return }
        self.cols = cols
        self.rows = rows
        guard let writer = stdinWriter else { return }
        Task {
            try? await writer.changeSize(cols: cols, rows: rows, pixelWidth: 0, pixelHeight: 0)
        }
    }

    public func handleReturnToForeground() {
        if case .disconnected = state {
            reconnect()
        } else {
            bridge.notifyNetworkChange(forceReconnect: false)
        }
    }

    public func disconnect(reason: String? = "已断开") {
        ptyTask?.cancel()
        ptyTask = nil
        cleanupRuntime()
        if let reason {
            state = .disconnected(reason)
        } else {
            state = .idle
        }
    }

    private func cleanupRuntime() {
        stdinWriter = nil
        if let c = client {
            client = nil
            Task { try? await c.close() }
        }
        bridge.stop()
    }

    private func makeAuthMethod(for profile: SSHHostProfile) throws -> SSHAuthenticationMethod {
        switch profile.authMode {
        case .ed25519Key:
            let key = try SSHKeyStore.ensureEd25519Key(tag: profile.keyTag)
            return .ed25519(username: profile.username, privateKey: key)
        case .password:
            let pw = SSHKeyStore.loadPassword(for: profile.id) ?? ""
            return .passwordBased(username: profile.username, password: pw)
        }
    }
}
