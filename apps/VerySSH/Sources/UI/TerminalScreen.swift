import SwiftTerm
import SwiftUI
import UIKit

struct TerminalScreen: View {
    let profile: SSHHostProfile

    @Environment(\.scenePhase) private var scenePhase
    @State private var session = SSHTerminalSession()
    @State private var fontSize: CGFloat = 13
    @State private var ctrlActive = false
    @State private var terminalViewRef = WeakTerminalRef()

    var body: some View {
        VStack(spacing: 0) {
            statusBar
            SwiftTermContainer(
                session: session,
                fontSize: fontSize,
                ctrlActive: $ctrlActive,
                terminalRef: terminalViewRef
            )
            .ignoresSafeArea(.container, edges: .horizontal)
            accessoryKeyboardBar
        }
        .background(SwiftUI.Color.black)
        .navigationTitle(profile.name)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItemGroup(placement: .topBarTrailing) {
                Button { fontSize = max(9, fontSize - 1) } label: {
                    Text("A-").font(.caption.bold())
                }
                Button { fontSize = min(24, fontSize + 1) } label: {
                    Text("A+").font(.caption.bold())
                }
                Button { session.reconnect() } label: {
                    Image(systemName: "arrow.clockwise")
                }
            }
        }
        .onAppear {
            session.connect(profile: profile)
        }
        .onDisappear {
            session.disconnect(reason: nil)
        }
        .onChange(of: scenePhase) { _, newPhase in
            if newPhase == .active {
                session.handleReturnToForeground()
            }
        }
    }

    private var statusBar: some View {
        HStack(spacing: 8) {
            Circle()
                .fill(statusColor)
                .frame(width: 8, height: 8)
            Text(statusText)
                .font(.caption.monospaced())
                .foregroundStyle(.white.opacity(0.88))
                .lineLimit(1)
            Spacer()
            if case .disconnected = session.state {
                Button("重连") { session.reconnect() }
                    .font(.caption.bold())
                    .buttonStyle(.borderedProminent)
                    .controlSize(.mini)
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 6)
        .background(SwiftUI.Color(white: 0.12))
    }

    private var accessoryKeyboardBar: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 6) {
                keyButton("Esc") { session.send(TerminalKeyMapper.escapeSequence) }
                keyButton("Tab") { session.send(TerminalKeyMapper.tabSequence) }
                Button {
                    ctrlActive.toggle()
                } label: {
                    Text("Ctrl")
                        .font(.caption.monospaced().bold())
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(ctrlActive ? SwiftUI.Color.accentColor : SwiftUI.Color(white: 0.22), in: RoundedRectangle(cornerRadius: 6))
                        .foregroundStyle(.white)
                }
                keyButton("C-c") { session.send(TerminalKeyMapper.ctrlC) }
                keyButton("C-d") { session.send(TerminalKeyMapper.ctrlD) }
                keyButton("C-l") { session.send(TerminalKeyMapper.ctrlL) }
                keyButton("↑") { session.send(TerminalKeyMapper.arrowUp) }
                keyButton("↓") { session.send(TerminalKeyMapper.arrowDown) }
                keyButton("←") { session.send(TerminalKeyMapper.arrowLeft) }
                keyButton("→") { session.send(TerminalKeyMapper.arrowRight) }
                keyButton("|") { session.send(Data("|".utf8)) }
                keyButton("/") { session.send(Data("/".utf8)) }
                keyButton("~") { session.send(Data("~".utf8)) }
                keyButton("-") { session.send(Data("-".utf8)) }
                keyButton("收起") {
                    terminalViewRef.view?.resignFirstResponder()
                }
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 6)
        }
        .background(SwiftUI.Color(white: 0.10))
    }

    private func keyButton(_ label: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(label)
                .font(.caption.monospaced())
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(SwiftUI.Color(white: 0.22), in: RoundedRectangle(cornerRadius: 6))
                .foregroundStyle(.white)
        }
    }

    private var statusColor: SwiftUI.Color {
        switch session.state {
        case .connected: return .green
        case .connecting: return .orange
        case .disconnected: return .red
        case .idle: return .gray
        }
    }

    private var statusText: String {
        switch session.state {
        case .idle: return "就绪"
        case .connecting(let msg): return msg
        case .connected(let via): return "已连接 · \(via)"
        case .disconnected(let msg): return msg ?? "已断开"
        }
    }
}

final class WeakTerminalRef {
    weak var view: TerminalView?
}

private struct SwiftTermContainer: UIViewRepresentable {
    let session: SSHTerminalSession
    let fontSize: CGFloat
    @Binding var ctrlActive: Bool
    let terminalRef: WeakTerminalRef

    func makeCoordinator() -> Coordinator {
        Coordinator(session: session, ctrlActive: $ctrlActive)
    }

    func makeUIView(context: Context) -> TerminalView {
        let tv = TerminalView(frame: .zero)
        tv.backgroundColor = .black
        tv.nativeForegroundColor = .white
        tv.nativeBackgroundColor = .black
        tv.font = UIFont.monospacedSystemFont(ofSize: fontSize, weight: .regular)
        tv.terminalDelegate = context.coordinator
        terminalRef.view = tv
        session.onOutput = { [weak tv] slice in
            tv?.feed(byteArray: slice)
        }
        DispatchQueue.main.async {
            _ = tv.becomeFirstResponder()
        }
        return tv
    }

    func updateUIView(_ uiView: TerminalView, context: Context) {
        uiView.font = UIFont.monospacedSystemFont(ofSize: fontSize, weight: .regular)
    }

    final class Coordinator: NSObject, TerminalViewDelegate {
        let session: SSHTerminalSession
        @Binding var ctrlActive: Bool

        init(session: SSHTerminalSession, ctrlActive: Binding<Bool>) {
            self.session = session
            _ctrlActive = ctrlActive
        }

        func send(source: TerminalView, data: ArraySlice<UInt8>) {
            var payload = Data(data)
            if ctrlActive {
                payload = TerminalKeyMapper.applyCtrlModifier(to: payload)
                DispatchQueue.main.async { self.ctrlActive = false }
            }
            Task { @MainActor in
                session.send(payload)
            }
        }

        func sizeChanged(source: TerminalView, newCols: Int, newRows: Int) {
            Task { @MainActor in
                session.resize(cols: newCols, rows: newRows)
            }
        }

        func setTerminalTitle(source: TerminalView, title: String) {}
        func hostCurrentDirectoryUpdate(source: TerminalView, directory: String?) {}
        func scrolled(source: TerminalView, position: Double) {}
        func requestOpenLink(source: TerminalView, link: String, params: [String: String]) {
            if let url = URL(string: link) {
                DispatchQueue.main.async { UIApplication.shared.open(url) }
            }
        }
        func bell(source: TerminalView) {}
        func clipboardCopy(source: TerminalView, content: Data) {
            if let str = String(data: content, encoding: .utf8) {
                DispatchQueue.main.async { UIPasteboard.general.string = str }
            }
        }
        func rangeChanged(source: TerminalView, startY: Int, endY: Int) {}
    }
}
