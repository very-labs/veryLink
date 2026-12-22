#if os(macOS)
import AppKit
import VeryPass

// No command line parameters, files, network calls or automatic clipboard reads.
let app = NSApplication.shared
app.setActivationPolicy(.regular)
let menu = NSMenu()
let edit = NSMenu(title: "编辑")
edit.addItem(withTitle: "粘贴", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
edit.addItem(withTitle: "全选", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
let editItem = NSMenuItem()
editItem.submenu = edit
menu.addItem(editItem)
app.mainMenu = menu
app.activate()

func compose() throws -> CGImage? {
    let prompt = NSAlert()
    prompt.messageText = "veryPass · 本机合码"
    prompt.informativeText = "分别粘贴 NAS 管理页的邀请文本和 DSH 一次性配对链接。仅在此 Mac 上生成，不会延长有效期。"
    let nas = NSSecureTextField(frame: NSRect(x: 0, y: 40, width: 420, height: 30))
    let dsh = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 420, height: 30))
    nas.placeholderString = "NAS 邀请 JSON"
    dsh.placeholderString = "DSH 地址（仅接受 ?pair=…）"
    let form = NSView(frame: NSRect(x: 0, y: 0, width: 420, height: 72))
    form.addSubview(nas); form.addSubview(dsh)
    prompt.accessoryView = form
    prompt.window.initialFirstResponder = nas
    prompt.addButton(withTitle: "生成二维码")
    prompt.addButton(withTitle: "取消")
    guard prompt.runModal() == .alertFirstButtonReturn else { return nil }
    return try CombinedQR.make(invitation: nas.stringValue, dsh: dsh.stringValue)
}

do {
    if let code = try compose() {
        let sheet = NSAlert()
        sheet.messageText = "用 Pocket 扫码，分别核对 NAS 和 DSH"
        sheet.informativeText = "请勿截图或分享；及时清理剪贴板。此窗口最多保留两分钟。"
        let width = min(540, (NSScreen.main?.visibleFrame.height ?? 760) - 260)
        let view = NSImageView(frame: NSRect(x: 0, y: 0, width: width, height: width))
        view.image = NSImage(cgImage: code, size: view.frame.size)
        sheet.accessoryView = view
        sheet.addButton(withTitle: "关闭")
        DispatchQueue.main.asyncAfter(deadline: .now() + 120) { NSApp.abortModal() }
        sheet.runModal()
    }
} catch {
    let alert = NSAlert()
    alert.messageText = "无法合码，请检查原始 NAS 邀请和 DSH 一次性配对链接。"
    alert.runModal()
}
#endif
