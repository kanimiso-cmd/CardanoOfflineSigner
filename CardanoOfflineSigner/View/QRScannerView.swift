//
//  QRScannerView.swift
//  CardanoOfflineSigner
//
//

import SwiftUI
import UIKit
import AVFoundation
import URKit

struct QRScannerView: UIViewControllerRepresentable {
    enum Purpose {
        case signing((UR) -> Void)
        case connection((UR) -> Void)
        case vaultMigration(String, (UR) -> Void)

        var urType: String {
            switch self {
            case .signing: "cardano-sign-request"
            case .connection: "qr-hardware-call"
            case .vaultMigration(let type, _): type
            }
        }
    }

    let purpose: Purpose
    let onError: (String) -> Void
    let onProgress: (Double) -> Void

    func makeUIViewController(context: Context) -> ScannerController {
        let controller = ScannerController()
        controller.purpose = purpose
        controller.onError = onError
        controller.onProgress = onProgress
        return controller
    }

    func updateUIViewController(
        _ uiViewController: ScannerController,
        context: Context
    ) {}

    static func dismantleUIViewController(_ controller: ScannerController, coordinator: ()) {
        controller.stopCapture()
    }

    final class ScannerController: UIViewController,
        AVCaptureMetadataOutputObjectsDelegate {

        var purpose: Purpose?
        var onError: ((String) -> Void)?
        var onProgress: ((Double) -> Void)?
        private let urDecoder = URDecoder()

        private let session = AVCaptureSession()
        private var previewLayer: AVCaptureVideoPreviewLayer?
        private var didScan = false
        private let captureQueue = DispatchQueue(label: "CardanoOfflineSigner.QRCapture")
        private var appearanceID: UUID?

        private var migrationFrameCount = 0
        private let maxMigrationFrames = 256

        override func viewDidLoad() {
            super.viewDidLoad()
            view.backgroundColor = .black

            let preview = AVCaptureVideoPreviewLayer(session: session)
            preview.videoGravity = .resizeAspectFill
            preview.frame = view.bounds
            view.layer.addSublayer(preview)
            previewLayer = preview
        }

        override func viewDidLayoutSubviews() {
            super.viewDidLayoutSubviews()
            previewLayer?.frame = view.bounds
        }

        override func viewDidAppear(_ animated: Bool) {
            super.viewDidAppear(animated)

            let id = UUID()
            appearanceID = id
            AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
                DispatchQueue.main.async { [weak self] in
                    guard let self, self.appearanceID == id else { return }
                    guard granted else {
                        self.onError?(appText("カメラの使用が許可されていません。", "Camera access is disabled."))
                        return
                    }
                    self.configureAndStart()
                }
            }
        }

        private func configureAndStart() {
            if !session.inputs.isEmpty {
                startCapture()
                return
            }
            guard let camera = AVCaptureDevice.default(
                .builtInWideAngleCamera,
                for: .video,
                position: .back
            ) else {
                onError?(appText("カメラが見つかりません。", "No camera was found."))
                return
            }

            do {
                let input = try AVCaptureDeviceInput(device: camera)
                let output = AVCaptureMetadataOutput()

                session.beginConfiguration()

                guard session.canAddInput(input),
                      session.canAddOutput(output) else {
                    session.commitConfiguration()
                    onError?(appText("QRスキャナーを設定できません。", "Could not configure the QR scanner."))
                    return
                }

                session.addInput(input)
                session.addOutput(output)

                // MainActor上でDelegateを登録する
                output.setMetadataObjectsDelegate(
                    self,
                    queue: .main
                )
                output.metadataObjectTypes = [.qr]

                session.commitConfiguration()

                startCapture()

            } catch {
                onError?(appText("カメラの初期化に失敗しました。", "Could not start the camera."))
            }
        }

        private func startCapture() {
            let captureSession = session
            captureQueue.async {
                if !captureSession.isRunning {
                    captureSession.startRunning()
                }
            }
        }

        override func viewWillDisappear(_ animated: Bool) {
            super.viewWillDisappear(animated)
            stopCapture()
        }

        func stopCapture() {
            appearanceID = nil
            let captureSession = session
            captureQueue.async {
                if captureSession.isRunning {
                    captureSession.stopRunning()
                }
            }
        }

        func metadataOutput(
            _ output: AVCaptureMetadataOutput,
            didOutput metadataObjects: [AVMetadataObject],
            from connection: AVCaptureConnection
        ) {
            guard appearanceID != nil, !didScan,
                  let code = metadataObjects.first(
                    where: { $0 is AVMetadataMachineReadableCodeObject }
                  ) as? AVMetadataMachineReadableCodeObject,
                  let value = code.stringValue else {
                return
            }

            // カメラからはメインキューで通知される前提
            guard value.utf8.count <= 4096 else {
                return
            }

            guard let purpose else { return }
            let normalized = value.lowercased()
            guard normalized.hasPrefix("ur:") else { return }
            guard normalized.hasPrefix("ur:\(purpose.urType)/") else {
                didScan = true
                onError?(appText("この画面ではこの種類のQRコードを読み取れません。", "This screen does not accept this type of QR code."))
                return
            }
            if purpose.urType.hasPrefix("cardano-vault-migration-") {
                migrationFrameCount += 1
                guard migrationFrameCount <= maxMigrationFrames else {
                    didScan = true
                    onError?(appText("鍵移行QRの受信フレーム数が上限を超えました", "The transfer QR code exceeded the frame limit."))
                    return
                }
            }
            // 同一のデコーダーに各フレームを渡す
            guard urDecoder.receivePart(value) else {
                return
            }

            onProgress?(
                urDecoder.estimatedPercentComplete
            )

            // 復元が終わるまでは読み取りを続ける
            guard let result = urDecoder.result else {
                return
            }

            didScan = true

            switch result {
            case .success(let ur):
                switch purpose {
                case .signing(let handler), .connection(let handler), .vaultMigration(_, let handler):
                    handler(ur)
                }
            case .failure(let error):
                onError?(
                    appText("URの復元に失敗しました: \(error.localizedDescription)", "Could not decode the UR data. \(error.localizedDescription)")
                )
            }
        }
    }
}
