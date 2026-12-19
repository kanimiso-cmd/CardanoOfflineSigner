import SwiftUI

@main struct MyApp: App {
    @Environment(\.scenePhase) private var scenePhase
    @AppStorage(AppLanguage.preference) private var language = ""
    @State private var setupLanguage = AppLanguage.english
    @State private var resetNoticeLanguage: AppLanguage?
    @StateObject private var airGap = AirGapMonitor()
    @StateObject private var authentication = StartupAuthentication()
    @StateObject private var signing = TransactionSigningSession()

    // Before 1.1 is confirmed, share the draft with 1.z without completing setup.
    private var lockLanguage: Binding<AppLanguage> {
        Binding {
            AppLanguage(rawValue: language) ?? setupLanguage
        } set: { choice in
            if AppLanguage(rawValue: language) == nil {
                setupLanguage = choice
            } else {
                language = choice.rawValue
            }
        }
    }

    var body: some Scene {
        WindowGroup {
            root
                .environment(\.locale, Locale(identifier: lockLanguage.wrappedValue.rawValue))
                .disabled(resetNoticeLanguage != nil)
                .accessibilityHidden(resetNoticeLanguage != nil)
                .overlay {
                    if let resetNoticeLanguage, scenePhase == .active {
                        ResetNotice(language: resetNoticeLanguage) {
                            self.resetNoticeLanguage = nil
                        }
                    }
                }
                .environmentObject(airGap)
                .onChange(of: airGap.gate.connectionViolationCount) { _, _ in
                    relock()
                }
                .onChange(of: authentication.resetCount) { _, _ in
                    // The erase has already succeeded. Preserve only the language of this notice.
                    resetNoticeLanguage = lockLanguage.wrappedValue
                    setupLanguage = .english
                    language = ""
                    airGap.requireConfirmation()
                }
                .onChange(of: authentication.state) { _, state in
                    if state != .authenticated { cancelSigning() }
                }
                .onChange(of: scenePhase, initial: true) { _, phase in
                    if phase == .active {
                        authentication.loadIfNeeded()
                        let configured: Bool
                        if case .login = authentication.state {
                            configured = AppLanguage(rawValue: language) != nil
                        } else {
                            configured = false
                        }
                        airGap.start(configuredLogin: configured)
                    } else {
                        airGap.suspend()
                        if phase == .background {
                            relock()
                        } else if signing.pending != nil && !signing.keepDuringFaceID {
                            cancelSigning()
                        }
                    }
                }
        }
    }

    @ViewBuilder private var root: some View {
        if scenePhase != .active {
            Color(uiColor: .systemBackground).ignoresSafeArea()
        } else if case .blocked = airGap.gate.access {
            AirGapLockView(access: airGap.gate.access, language: lockLanguage, confirmSettings: airGap.confirmSettings)
        } else if AppLanguage(rawValue: language) == nil {
            LanguageSelectionView(choice: $setupLanguage) { choice in
                airGap.requireConfirmation()
                language = choice.rawValue
            }
        } else if airGap.gate.access != .unlocked {
            AirGapLockView(access: airGap.gate.access, language: lockLanguage, confirmSettings: airGap.confirmSettings)
        } else if authentication.state != .authenticated {
            StartupAuthenticationView(authentication: authentication)
        } else if let response = signing.response {
            ScrollView {
                AnimatedURView(
                    ur: response, title: signing.pending?.request.isPartial == true
                        ? appText("部分署名QR", "Partial signature QR") : appText("署名済みQR", "Signed transaction"),
                    scanInstruction: appText("ウォレットアプリでこのQRコードを読み取ってください。", "Scan this QR code with your wallet app."),
                    closeLabel: appText("完了", "Done"), onClose: signing.cancel
                )
            }
        } else if let pending = signing.pending {
            if signing.selectingKey {
                TransactionSigningControls(keys: pending.keys, session: signing, authentication: authentication)
                    .task(id: signing.approvedKeyID) {
                        guard !Task.isCancelled, scenePhase == .active,
                              airGap.gate.access == .unlocked,
                              authentication.state == .authenticated else { return }
                        signing.finishApproved()
                    }
            } else {
                TransactionReviewView(
                    review: pending.request.review, signing: pending.request, onCancel: cancelSigning
                ) {
                    if pending.request.isPartial {
                        PartialApprovalButton(request: pending.request) {
                            signing.startApproval(partialConsent: pending.request.reviewID)
                        }
                        .id(pending.request.reviewID)
                    } else {
                        Button(appText("署名する", "Sign")) { signing.startApproval() }
                    }
                }
            }
        } else {
            ContentView(authentication: authentication) { request in
                guard scenePhase == .active, airGap.gate.access == .unlocked,
                      authentication.state == .authenticated else { return }
                signing.begin(request)
            }
        }
    }

    private func relock() {
        cancelSigning()
        authentication.relock()
    }

    private func cancelSigning() {
        if signing.waitingForFaceID { authentication.cancelFaceID() }
        signing.cancel()
    }
}

private struct AirGapLockView: View {
    let access: AirGapGate.Access
    @Binding var language: AppLanguage
    let confirmSettings: () -> Void

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                if case .blocked = access {
                    LanguagePicker(choice: $language)
                        .pickerStyle(.segmented)
                }
                Label(language.text("通信遮断の確認", "Confirm communications are off"), systemImage: "lock.shield")
                    .font(.title2.bold())
                    .accessibilityAddTraits(.isHeader)

                switch access {
                case .checking:
                    ProgressView(language.text("通信状態を確認中…", "Checking communications…"))
                case let .blocked(network, bluetooth):
                    Text(language.text("通信が有効になっています。iPhoneの設定を確認してください。", "Communications are enabled. Check your iPhone settings."))
                    if network {
                        Label(language.text("利用可能なネットワーク", "Available network connection"), systemImage: "network")
                    }
                    if bluetooth {
                        Label("Bluetooth", systemImage: "antenna.radiowaves.left.and.right")
                    }
                    Text(language.text("通信設定を変更すると、自動で再判定します。", "The app will check again when your settings change."))
                case .confirmationRequired(let bluetoothUnverified):
                    Text(language.text("機内モードをオンにし、モバイル通信、Wi-Fi、Bluetoothをオフにしてください。衛星通信とAirDropも使用しないでください。", "Turn on Airplane Mode. Turn off cellular data, Wi-Fi, and Bluetooth. Keep satellite communications and AirDrop off."))
                    Text(language.text("Wi-FiとBluetoothを完全にオフにするには、コントロールセンターではなくiPhoneの「設定」でオフにしてください。", "To turn off Wi-Fi and Bluetooth completely, use iPhone Settings instead of Control Center."))
                    if bluetoothUnverified {
                        Text(language.text("Bluetoothの状態を取得できません。設定でオフになっていることを確認してください。", "Bluetooth status is unavailable. Check that Bluetooth is off in Settings."))
                    }
                    Text(language.text("ロックダウンモードの使用を推奨します（任意）。", "Lockdown Mode is recommended but optional."))
                        .foregroundStyle(.secondary)
                    Button(language.text("確認しました", "I've checked"), action: confirmSettings)
                        .buttonStyle(.borderedProminent)
                case .unlocked:
                    EmptyView()
                }
            }
            .frame(maxWidth: 480, alignment: .leading)
            .padding(24)
            .frame(maxWidth: .infinity)
        }
    }
}

// A view overlay can be shown even as a password, delete or transfer sheet closes.
private struct ResetNotice: View {
    let language: AppLanguage
    let onDismiss: () -> Void

    var body: some View {
        ZStack {
            Color.black.opacity(0.45).ignoresSafeArea()
            ViewThatFits(in: .vertical) {
                content
                ScrollView { content }
            }
            .frame(maxWidth: 340)
            .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 24))
            .padding(24)
            .accessibilityElement(children: .contain)
            .accessibilityAddTraits(.isModal)
        }
    }

    private var content: some View {
        VStack(spacing: 16) {
            Text(language.text("アプリをリセットしました", "App reset"))
                .font(.headline)
                .accessibilityAddTraits(.isHeader)
            Text(language.text(
                "誤ったパスワードが5回連続で入力されたため、登録されたすべてのデータを消去しました。初期画面に戻ります。",
                "The app password was entered incorrectly five times in a row. All saved data has been erased. You’ll return to initial setup."
            ))
            .font(.body)
            Button(action: onDismiss) {
                Text("OK").frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
        }
        .multilineTextAlignment(.center)
        .padding(24)
        .fixedSize(horizontal: false, vertical: true)
    }
}
