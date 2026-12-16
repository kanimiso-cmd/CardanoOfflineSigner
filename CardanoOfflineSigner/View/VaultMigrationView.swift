import SwiftUI
import URKit

@available(iOS 26.0, *)
struct VaultMigrationView: View {
    let entries: [PrivateKeyVault.Entry]
    let authentication: StartupAuthentication
    var receiveOnly = false
    var onReceived: () -> Void = {}

    @EnvironmentObject private var airGap: AirGapMonitor

    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    @State private var phase: Phase = .start
    @State private var scan: Scan?
    @State private var scanReturnedResult = false
    @State private var progress = 0.0
    @State private var selected: Set<UUID> = []
    @State private var fingerprint = ""
    @State private var input = AppPasswordInput()
    @FocusState private var editingCode: Bool
    @State private var error: String?

    private enum Phase {
        case start
        case selection
        case receiving(VaultMigrationTransfer.Receiver, UR)
        case approve(CardanoMigrationRequestCBOR)
        case outgoing(VaultMigrationTransfer.Outgoing)
        case stored([String], UR)
        case verified
    }

    private struct Scan: Identifiable {
        let id = UUID()
        let type: String
        let title: String
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 16) {
                    if let error { Text(error).foregroundStyle(.red) }
                    switch phase {
                    case .start:
                        if !receiveOnly {
                            Button(appText("別端末へ送る鍵を選ぶ", "Select keys to send")) { phase = .selection }
                                .disabled(entries.isEmpty)
                        }
                        Button(appText("別端末から鍵を受け取る", "Receive keys from another iPhone")) { prepareReceiver() }
                    case .selection:
                        Text(appText("コピーする鍵を選んでください。", "Choose which keys to copy."))
                        ForEach(entries) { entry in
                            Toggle(entry.name, isOn: selection(for: entry.id))
                                .disabled(!selected.contains(entry.id) && selected.count >= VaultMigrationTransfer.maximumKeys)
                        }
                        Text(appText("\(selected.count)件選択中（最大\(VaultMigrationTransfer.maximumKeys)件）", "\(selected.count) selected (up to \(VaultMigrationTransfer.maximumKeys))"))
                            .font(.footnote)
                        Button(appText("新端末の移行要求QRを読む", "Scan the receiving iPhone’s request QR")) {
                            startScan(VaultMigrationTransfer.requestType, title: appText("移行要求QR", "Transfer request QR"))
                        }
                        .disabled(selected.isEmpty)
                    case let .receiving(receiver, qr):
                        Text(appText("移行先コード", "Transfer code"))
                        Text(CardanoMigrationFingerprint.display(request: receiver.request))
                            .monospaced().font(.footnote)
                        AnimatedURView(ur: qr, title: appText("移行要求QR", "Transfer request QR"),
                            scanInstruction: appText("旧端末でこのQRを読み、ここに表示された移行先コードを旧端末に入力してください。", "Scan this QR code with the sending iPhone and enter the transfer code shown here on that iPhone."),
                            closeLabel: appText("旧端末の暗号化された鍵QRを読む", "Scan encrypted keys from the sending iPhone")) {
                            startScan(VaultMigrationTransfer.transferType, title: appText("暗号化された鍵QR", "Encrypted key QR"))
                        }
                    case .approve(let request):
                        Text(appText("移行先端末に表示される16桁コードを入力してください。", "Enter the 16-character code displayed on the receiving iPhone."))
                        TextField(appText("ハイフンは省略", "Hyphens optional"), text: $fingerprint)
                            .textFieldStyle(.roundedBorder)
                            .focused($editingCode)
                            .onChange(of: editingCode) { _, editing in
                                if editing { input.close() }
                            }
                            .textInputAutocapitalization(.characters)
                            .autocorrectionDisabled()
                            .accessibilityLabel(appText("移行先コード。ハイフンは省略できます。", "Transfer code. Hyphens are optional."))
                            .monospaced()
                        AppPasswordField(input: $input) { editingCode = false }
                        AttemptsLabel(authentication: authentication)
                        Text(appText("5回連続で間違えると、保管済みの秘密鍵と認証設定が消去されます。", "Five consecutive incorrect passwords will erase saved private keys and authentication settings."))
                            .font(.footnote)
                        Button(appText("承認して暗号化された鍵QRを表示", "Approve and show encrypted keys")) { send(request) }
                            .disabled(fingerprint.isEmpty || !AppPassword.isValid(input[.password]))
                    case .outgoing(let outgoing):
                        AnimatedURView(ur: outgoing.qr, title: appText("暗号化された鍵QR", "Encrypted key QR"),
                            scanInstruction: appText("新端末で読み取ってください。登録後、新端末に受領確認QRが表示されます。", "Scan with the receiving iPhone. Once the keys are saved, a receipt QR code will appear there."),
                            closeLabel: appText("送信内容の最終チェック", "Verify transfer")) {
                            startScan(VaultMigrationTransfer.receiptType, title: appText("新端末の受領確認QR", "Receiving iPhone’s receipt QR"))
                        }
                        Button(appText("チェックを省略して終了する", "Finish without verification")) { dismiss() }
                    case let .stored(names, receipt):
                        Text(appText("登録した鍵（\(names.count)件）", "Saved keys (\(names.count))"))
                        Text(names.joined(separator: "\n"))
                        AnimatedURView(ur: receipt, title: appText("受領確認QR", "Receipt QR"),
                            scanInstruction: appText("すべての鍵を登録し、保存内容を確認しました。最終チェックをする場合は旧端末でこのQRを読み取ってください。", "All keys were saved and verified. To verify the transfer, scan this QR code with the sending iPhone."))
                    case .verified:
                        Text(appText("正常に受け渡しが完了しました。", "Transfer verified successfully."))
                        Button(appText("閉じる", "Close")) { dismiss() }
                    }
                }
                .padding()
                .multilineTextAlignment(.center)
            }
            .appPasswordKeypad($input)
            .navigationTitle(appText("鍵の引っ越し", "Transfer keys"))
            .toolbar { Button(appText("閉じる", "Close")) { dismiss() } }
        }
        .onAppear {
            if receiveOnly, case .start = phase, error == nil { prepareReceiver() }
        }
        .sheet(item: $scan, onDismiss: {
            // A Cancel or swipe ends the whole transfer. A decoder error can be retried.
            if !scanReturnedResult {
                endSession()
                dismiss()
            }
        }) { item in
            NavigationStack {
                QRScannerView(purpose: .vaultMigration(item.type, { ur in
                    guard scan?.id == item.id, scenePhase == .active,
                          airGap.gate.access == .unlocked, authentication.state == .authenticated else { return }
                    scanReturnedResult = true
                    do { try handleScan(ur) }
                    catch VaultMigrationTransfer.Failure.rollbackFailed {
                        phase = .start
                        onReceived()
                        error = appText("登録の途中で失敗し、一部の鍵が残っている可能性があります。保管庫を確認してください。", "Some keys may have been saved before the transfer failed. Check the vault.")
                    } catch {
                        self.error = item.type == VaultMigrationTransfer.receiptType
                            ? appText("今回の送信に対応する受領確認QRを確認できませんでした。", "This receipt QR code could not be verified for the current transfer.")
                            : appText("QRを検証できないか、鍵の登録に失敗しました。", "Could not verify the QR code or save the keys.")
                    }
                    scan = nil
                }), onError: { message in
                    guard scan?.id == item.id else { return }
                    scanReturnedResult = true
                    error = message
                    scan = nil
                }, onProgress: { value in
                    guard scan?.id == item.id else { return }
                    progress = value
                })
                .overlay(alignment: .bottom) {
                    ScanProgressView(progress: progress)
                        .padding()
                        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
                        .padding()
                }
                .navigationTitle(item.title)
                .toolbar { Button(appText("中止", "Cancel")) { scan = nil } }
            }
        }
        .onDisappear {
            // A full-screen scanner can temporarily cover the transfer view.
            if scan == nil { endSession() }
        }
        .onChange(of: scenePhase) { _, state in
            if state == .background {
                endSession()
                error = appText("画面を離れたため移行セッションを終了しました。", "The transfer session ended when you left the screen.")
            }
        }
    }

    private func endSession() {
        scan = nil
        phase = .start
        selected.removeAll()
        fingerprint = ""
        input.clear()
    }

    private func selection(for id: UUID) -> Binding<Bool> {
        Binding {
            selected.contains(id)
        } set: { enabled in
            if enabled { selected.insert(id) }
            else { selected.remove(id) }
        }
    }

    private func prepareReceiver() {
        do {
            let receiver = try VaultMigrationTransfer.Receiver()
            phase = .receiving(receiver, try receiver.requestQR())
            error = nil
        } catch {
            self.error = appText("移行要求QRを作成できませんでした。", "Could not create a transfer request QR code.")
        }
    }

    private func handleScan(_ ur: UR) throws {
        switch phase {
        case .selection:
            phase = .approve(try VaultMigrationTransfer.parseRequest(ur))
        case .receiving(let receiver, _):
            let (saved, receipt) = try receiver.receive(ur, into: PrivateKeyVault.live())
            phase = .stored(saved.map(\.name), receipt)
            onReceived()
        case .outgoing(let outgoing):
            try outgoing.verify(ur)
            phase = .verified
        default:
            return
        }
    }

    private func startScan(_ type: String, title: String) {
        progress = 0
        error = nil
        scanReturnedResult = false
        scan = Scan(type: type, title: title)
    }

    private func send(_ request: CardanoMigrationRequestCBOR) {
        let ids = entries.map(\.id).filter { selected.contains($0) }
        guard scenePhase == .active, airGap.gate.access == .unlocked,
              authentication.state == .authenticated, !ids.isEmpty else { return }
        editingCode = false
        let password = input[.password]
        input.clear()
        var approval = CardanoMigrationApprovalGate()
        approval.setRequest(request)
        do {
            try approval.approve(destinationCode: fingerprint.trimmingCharacters(in: .whitespacesAndNewlines))
        } catch {
            self.error = appText("新端末の移行先コードと一致しません。", "The code does not match the receiving iPhone.")
            return
        }
        guard approval.canTransfer(for: request) else { return }
        switch authentication.authorizeWithAppPassword(password) {
        case .approved:
            do {
                phase = .outgoing(try VaultMigrationTransfer.send(vault: PrivateKeyVault.live(), ids: ids, request: request))
                fingerprint = ""
                error = nil
            } catch VaultMigrationTransfer.Failure.batchTooLarge {
                phase = .selection
                error = appText("一度に送れるデータ量を超えました。鍵を分けて送ってください。", "Too much data for one transfer. Send fewer keys at a time.")
            } catch {
                self.error = appText("鍵を暗号化できませんでした。", "Could not encrypt the keys.")
            }
        case .rejected(let message):
            error = message
            input.retry()
        }
    }
}
