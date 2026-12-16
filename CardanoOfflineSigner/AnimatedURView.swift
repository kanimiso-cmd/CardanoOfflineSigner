//
//  AnimatedURView.swift
//  CardanoOfflineSigner
//
//
import SwiftUI
import UIKit
import URKit
import CoreImage.CIFilterBuiltins

struct AnimatedURView: View {
    let ur: UR
    let title: String
    var scanInstruction = appText("ウォレットアプリでKeystone接続を選び、このQRコードを読み取ってください。", "Select Keystone in your wallet app and scan this QR code.")
    var closeLabel = appText("閉じる", "Close")
    var onClose: (() -> Void)? = nil

    @Environment(\.dismiss) private var dismiss

    @State private var currentPart = ""

    var body: some View {
        VStack(spacing: 20) {
            Text(title)
                .font(.title2)
                .bold()

            if let image = makeQRCode(currentPart) {
                Image(uiImage: image)
                    .interpolation(.none)
                    .resizable()
                    .scaledToFit()
                    .frame(maxWidth: 290, maxHeight: 290)
                    .padding(10)
                    .background(Color.white)
            } else {
                ProgressView()
                    .frame(width: 290, height: 290)
            }

            Text(scanInstruction)
                .font(.footnote)
                .multilineTextAlignment(.center)

            Button(closeLabel) {
                if let onClose {
                    onClose()
                } else {
                    dismiss()
                }
            }
            .buttonStyle(.bordered)
        }
        .padding()
        .task {
            let encoder = UREncoder(
                ur,
                maxFragmentLen: 100
            )

            while !Task.isCancelled {
                currentPart = encoder.nextPart()

                // 単一フレームの場合は切替不要
                if encoder.isSinglePart {
                    break
                }

                try? await Task.sleep(
                    for: .milliseconds(300)
                )
            }
        }
    }

    private func makeQRCode(_ text: String) -> UIImage? {
        guard !text.isEmpty else {
            return nil
        }

        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.uppercased().utf8)
        filter.correctionLevel = "L"

        let context = CIContext()

        guard let output = filter.outputImage,
              let cgImage = context.createCGImage(
                output,
                from: output.extent
              ) else {
            return nil
        }

        return UIImage(cgImage: cgImage)
    }
}
