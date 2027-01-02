import SwiftUI
import UIKit

struct KeyManagerSheet: View {
    @Environment(\.dismiss) private var dismiss
    @State private var publicKeyLine: String = ""
    @State private var copied = false
    @State private var errorMsg: String?

    var body: some View {
        NavigationStack {
            Form {
                Section("本机 Ed25519 公钥（添加到目标主机 ~/.ssh/authorized_keys）") {
                    if let errorMsg {
                        Text(errorMsg).foregroundStyle(.red)
                    } else {
                        Text(publicKeyLine)
                            .font(.caption.monospaced())
                            .textSelection(.enabled)
                        Button {
                            UIPasteboard.general.string = publicKeyLine
                            copied = true
                        } label: {
                            Label(copied ? "已复制到剪贴板" : "复制公钥", systemImage: copied ? "checkmark" : "doc.on.doc")
                        }
                    }
                }

                Section("密钥轮换") {
                    Button(role: .destructive) {
                        do {
                            let fresh = try SSHKeyStore.rotateEd25519Key()
                            publicKeyLine = SSHKeyStore.openSSHPublicKey(for: fresh.publicKey)
                            copied = false
                            errorMsg = nil
                        } catch {
                            errorMsg = error.localizedDescription
                        }
                    } label: {
                        Label("重新生成 Ed25519 密钥对", systemImage: "arrow.triangle.2.circlepath")
                    }
                }
            }
            .navigationTitle("SSH 密钥管理")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("完成") { dismiss() }
                }
            }
            .onAppear {
                do {
                    let key = try SSHKeyStore.ensureEd25519Key()
                    publicKeyLine = SSHKeyStore.openSSHPublicKey(for: key.publicKey)
                } catch {
                    errorMsg = error.localizedDescription
                }
            }
        }
    }
}
