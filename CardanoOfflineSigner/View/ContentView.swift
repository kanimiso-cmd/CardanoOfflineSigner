import SwiftUI

struct ContentView: View {
    let authentication: StartupAuthentication
    let onSigningRequest: (CardanoSigningRequest) -> Void

    private enum VaultState { case loading, empty, ready, unavailable }
    @State private var vaultState = VaultState.loading
    @State private var showingSettings = false
    @State private var showingScanner = false
    @State private var showingPrivateKeyVault = false
    @State private var scanProgress = 0.0
    @State private var scanError: String?
    @State private var showingScanError = false
    @State private var pendingSigningRequest: CardanoSigningRequest?
    #if DEBUG && LOCAL_DEVELOPER_TESTS
    @State private var showingDeveloperTests = false
    #endif

    var body: some View {
        Group {
            switch vaultState {
            case .loading:
                ProgressView().onAppear(perform: checkVault)
            case .unavailable:
                VStack(spacing: 16) {
                    Text(appText("秘密鍵の一覧を読み込めませんでした。", "Could not load the list of private keys."))
                    Button(appText("再試行", "Try again"), action: checkVault)
                }
            case .empty:
                AddWalletView(authentication: authentication, canCancel: false, onRegistered: checkVault)
            case .ready:
                home
            }
        }
    }

    private func checkVault() {
        do {
            vaultState = try PrivateKeyVault.live().list().isEmpty ? .empty : .ready
        } catch {
            vaultState = .unavailable
        }
    }

    private var home: some View {
        NavigationStack {
            List {
                Button {
                    scanProgress = 0
                    scanError = nil
                    pendingSigningRequest = nil
                    showingScanner = true
                } label: {
                    Label(appText("トランザクションに署名する", "Sign a transaction"), systemImage: "camera.viewfinder")
                }

                Button {
                    showingPrivateKeyVault = true
                } label: {
                    Label(appText("ウォレット（秘密鍵）管理", "Manage wallets and keys"), systemImage: "key")
                }
                Section {
                    Text(appText("iPhoneのパスコードをオフにしないでください。保管済みの秘密鍵を読み出せなくなります。", "Keep your iPhone passcode enabled. If you turn it off, saved private keys will become inaccessible."))
                        .foregroundStyle(.secondary)
                }
            }
            .navigationTitle("Cardano Offline Signer")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button(appText("設定", "Settings"), systemImage: "gearshape") { showingSettings = true }
                }
            }
            #if DEBUG && LOCAL_DEVELOPER_TESTS
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button(appText("開発者テスト", "Developer tests"), systemImage: "wrench") { showingDeveloperTests = true }
                }
            }
            #endif
        }
        .sheet(isPresented: $showingSettings) {
            SignerSettingsView(authentication: authentication)
        }
        .sheet(isPresented: $showingPrivateKeyVault, onDismiss: checkVault) {
            PrivateKeyVaultView(authentication: authentication)
        }
        #if DEBUG && LOCAL_DEVELOPER_TESTS
        .sheet(isPresented: $showingDeveloperTests) {
            DeveloperTestsView()
        }
        #endif
        .sheet(isPresented: $showingScanner, onDismiss: finishScan) {
            NavigationStack {
                QRScannerView(
                    purpose: .signing { ur in
                        guard showingScanner else { return }
                        do {
                            pendingSigningRequest = try CardanoSigningRequest(ur: ur)
                        } catch let failure as CardanoSigningRequest.Failure {
                            scanError = failure.message
                        } catch {
                            scanError = appText("署名要求を読み込めませんでした。", "Could not read the signing request.")
                        }
                        showingScanner = false
                    },
                    onError: { message in
                        scanError = message
                        showingScanner = false
                    },
                    onProgress: { scanProgress = $0 }
                )
                .ignoresSafeArea(edges: .bottom)
                .overlay(alignment: .bottom) {
                    VStack(spacing: 10) {
                        Text(appText("ウォレットアプリが表示するトランザクションQRを読み取ってください", "Scan the transaction QR code displayed in your wallet app."))
                        ScanProgressView(progress: scanProgress)
                    }
                        .padding()
                        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
                        .padding()
                }
                .navigationTitle(appText("署名要求の読み取り", "Scan signing request"))
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button(appText("戻る", "Back")) { showingScanner = false }
                    }
                }
            }
        }
        .alert(appText("読み取りエラー", "Scan failed"), isPresented: $showingScanError) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(scanError ?? "")
        }
    }

    private func finishScan() {
        if let request = pendingSigningRequest {
            pendingSigningRequest = nil
            onSigningRequest(request)
        } else if scanError != nil {
            showingScanError = true
        }
    }
}

#Preview {
    ContentView(authentication: StartupAuthentication(), onSigningRequest: { _ in })
}

struct ScanProgressView: View {
    let progress: Double

    var body: some View {
        HStack {
            ProgressView(value: progress)
            Text(progress.formatted(.percent.precision(.fractionLength(0))))
                .monospacedDigit()
        }
    }
}
