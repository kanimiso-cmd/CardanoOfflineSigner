import SwiftUI
import URKit

struct WalletConnectionQRView: View {
    let entry: PrivateKeyVault.Entry
    let scansRequest: Bool
    @Environment(\.dismiss) private var dismiss
    @State private var response: UR?
    @State private var errorMessage: String?
    @State private var scanProgress = 0.0

    var body: some View {
        NavigationStack {
            Group {
                if let response {
                    ScrollView {
                        AnimatedURView(
                            ur: response, title: entry.name,
                            scanInstruction: scansRequest
                                ? appText("ウォレットアプリの接続画面で、この応答QRを読み取ってください。", "Scan this response QR code on the connection screen in your wallet app.")
                                : appText("ウォレットアプリでKeystone接続を選び、このQRコードを読み取ってください。", "Select Keystone in your wallet app and scan this QR code.")
                        )
                    }
                } else if let errorMessage {
                    VStack(spacing: 16) {
                        Text(errorMessage)
                        if scansRequest {
                            Button(appText("読み取り直す", "Scan again")) {
                                scanProgress = 0
                                self.errorMessage = nil
                            }
                            .buttonStyle(.bordered)
                        }
                    }
                    .padding()
                } else if scansRequest {
                    QRScannerView(
                        purpose: .connection { ur in
                            do {
                                showQR(try KeystoneConnectionRequest(ur: ur))
                            } catch let error as KeystoneConnectionRequest.Failure {
                                errorMessage = error.message
                            } catch {
                                errorMessage = appText("接続要求を読み取れませんでした。", "Could not read the connection request.")
                            }
                        },
                        onError: { errorMessage = $0 },
                        onProgress: { scanProgress = $0 }
                    )
                    .ignoresSafeArea(edges: .bottom)
                    .overlay(alignment: .bottom) {
                        ScanProgressView(progress: scanProgress)
                            .padding()
                            .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
                            .padding()
                    }
                } else {
                    ProgressView(appText("公開鍵QRを生成中…", "Generating public-key QR…"))
                }
            }
            .navigationTitle(response != nil || !scansRequest ? appText("公開鍵QR", "Public-key QR") : appText("接続要求QR", "Connection request QR"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                if response == nil {
                    ToolbarItem(placement: .cancellationAction) {
                        Button(appText("閉じる", "Close")) { dismiss() }
                    }
                }
            }
        }
        .task {
            if !scansRequest && response == nil && errorMessage == nil { showQR(nil) }
        }
    }

    private func showQR(_ request: KeystoneConnectionRequest?) {
        do {
            response = try CardanoKeystoneExport.makeUR(vault: PrivateKeyVault.live(), id: entry.id, request: request)
        } catch let error as KeystoneConnectionRequest.Failure {
            errorMessage = error.message
        } catch PrivateKeyVaultError.missingEncryptionKey {
            errorMessage = appText("この秘密鍵を読み出せません。", "Could not read this private key.")
        } catch {
            errorMessage = appText("公開鍵QRを生成できませんでした。", "Could not generate the public-key QR code.")
        }
    }
}
