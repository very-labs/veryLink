import Foundation
import Vision

enum InviteImage {
    // Interpret only one QR. Never open a URL or choose silently between invitations.
    static func decode(_ data: Data) throws -> String? {
        let request = VNDetectBarcodesRequest()
        request.symbologies = [.qr]
        try VNImageRequestHandler(data: data).perform([request])
        guard let codes = request.results, codes.count == 1 else { return nil }
        return codes[0].payloadStringValue
    }
}

#if os(iOS)
import AVFoundation
import PhotosUI
import SwiftUI
import VisionKit

@MainActor struct InviteScanner: View {
    @Environment(\.scenePhase) private var phase
    @State private var camera = false
    @State private var photo: PhotosPickerItem?
    @State private var busy = false
    @State private var failure = ""
    @State private var work: Task<Void, Never>?
    let receive: (String) -> Void

    var body: some View {
        Button(action: start) {
            Label("扫描 NAS 邀请码", systemImage: "qrcode.viewfinder")
                .frame(maxWidth: .infinity).padding(.vertical, 6)
        }
        .buttonStyle(.borderedProminent).disabled(busy)
        .accessibilityIdentifier("verylink-scan")
        .sheet(isPresented: $camera) {
            NavigationStack {
                CameraReader { value in
                    guard camera else { return }
                    camera = false
                    if let value { receive(value) }
                    else { failure = "相机暂不可用，请从相册选择二维码。" }
                }
                .overlay(alignment: .bottom) {
                    Text("将一张 NAS 邀请码对准镜头").padding().background(.regularMaterial, in: Capsule()).padding()
                }
                .navigationTitle("扫描邀请").navigationBarTitleDisplayMode(.inline)
                .toolbar { ToolbarItem(placement: .cancellationAction) { Button("取消") { camera = false } } }
            }
        }
        PhotosPicker(selection: $photo, matching: .images) {
            Label("从相册选取二维码", systemImage: "photo")
        }.disabled(busy)
        .onChange(of: photo) { _, item in
            guard let item else { return }
            failure = ""; busy = true
            work = Task {
                defer { busy = false; photo = nil; work = nil }
                let data = try? await item.loadTransferable(type: Data.self)
                guard !Task.isCancelled else { return }
                guard let data, data.count <= 24 * 1024 * 1024 else {
                    failure = "无法读取图片，请选择较小的二维码截图。"; return
                }
                let value = await Task.detached(priority: .userInitiated) { try? InviteImage.decode(data) }.value
                guard !Task.isCancelled, phase != .background else { return }
                if let value { receive(value) }
                else { failure = "未识别到唯一二维码，请裁剪后再试。" }
            }
        }
        .onChange(of: phase) { _, state in if state == .background { cancel() } }
        .onDisappear { cancel() }
        if busy { ProgressView("正在读取…") }
        if !failure.isEmpty { Text(failure).foregroundStyle(.secondary).font(.footnote) }
    }

    private func cancel() {
        work?.cancel(); photo = nil; camera = false
    }

    private func start() {
        failure = ""; busy = true
        work = Task {
            defer { busy = false; work = nil }
            guard DataScannerViewController.isSupported,
                  Bundle.main.object(forInfoDictionaryKey: "NSCameraUsageDescription") != nil else {
                failure = "此设备不支持实时扫码，请从相册选取。"; return
            }
            let allowed = await AVCaptureDevice.requestAccess(for: .video)
            guard !Task.isCancelled, phase != .background else { return }
            guard allowed else { failure = "请在系统设置中允许访问相机，或从相册选码。"; return }
            guard DataScannerViewController.isAvailable else { failure = "相机暂不可用，请从相册选码。"; return }
            camera = true
        }
    }
}

private struct CameraReader: UIViewControllerRepresentable {
    let finish: (String?) -> Void
    func makeCoordinator() -> Handler { Handler(finish) }
    func makeUIViewController(context: Context) -> DataScannerViewController {
        let scanner = DataScannerViewController(recognizedDataTypes: [.barcode(symbologies: [.qr])],
            qualityLevel: .accurate, recognizesMultipleItems: false, isHighlightingEnabled: true)
        scanner.delegate = context.coordinator
        Task { @MainActor [weak scanner] in
            guard let scanner, scanner.delegate != nil else { return }
            do { try scanner.startScanning() } catch { finish(nil) }
        }
        return scanner
    }
    func updateUIViewController(_ controller: DataScannerViewController, context: Context) {}
    static func dismantleUIViewController(_ controller: DataScannerViewController, coordinator: Handler) {
        controller.delegate = nil; controller.stopScanning()
    }
    @MainActor final class Handler: NSObject, DataScannerViewControllerDelegate {
        let finish: (String?) -> Void
        init(_ finish: @escaping (String?) -> Void) { self.finish = finish }
        func dataScanner(_ scanner: DataScannerViewController, didAdd addedItems: [RecognizedItem], allItems: [RecognizedItem]) {
            guard case .barcode(let code) = addedItems.first, let text = code.payloadStringValue else { return }
            scanner.stopScanning(); finish(text)
        }
        func dataScanner(_ scanner: DataScannerViewController, becameUnavailableWithError error: DataScannerViewController.ScanningUnavailable) {
            finish(nil)
        }
    }
}
#endif
