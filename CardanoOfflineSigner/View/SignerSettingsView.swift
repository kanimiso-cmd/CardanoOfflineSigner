import SwiftUI

struct SignerSettingsView: View {
    @Environment(\.dismiss) private var dismiss
    @ObservedObject var authentication: StartupAuthentication
    private struct Transfer: Identifiable {
        let id = UUID()
        let entries: [PrivateKeyVault.Entry]
    }
    @State private var transfer: Transfer?
    @State private var readFailed = false
    @AppStorage(SigningMode.preference) private var mode = SigningMode.safe

    var body: some View {
        NavigationStack {
            List {
                NavigationLink {
                    ChangePasswordView(authentication: authentication)
                } label: {
                    Label(appText("アプリパスワードを変更する", "Change app password"), systemImage: "lock.rotation")
                        .foregroundStyle(.blue)
                }
                NavigationLink {
                    FaceIDSettingsView(authentication: authentication)
                } label: {
                    Label(appText("Face IDの設定を変更する", "Change Face ID settings"), systemImage: "faceid")
                        .foregroundStyle(.blue)
                }
                if #available(iOS 26.0, *) {
                    Button(appText("秘密鍵を別のiPhoneに引っ越す", "Transfer keys to another iPhone"), systemImage: "iphone.and.arrow.forward") {
                        do {
                            transfer = Transfer(entries: try PrivateKeyVault.live().list())
                            readFailed = false
                        } catch {
                            readFailed = true
                        }
                    }
                    .tint(.blue)
                    if readFailed { Text(appText("秘密鍵の一覧を読み込めませんでした。", "Could not load the list of private keys.")).foregroundStyle(.red) }
                }
                Section {
                    if mode == .safe {
                        NavigationLink {
                            DisableSafeModeView(mode: $mode)
                        } label: {
                            Label(appText("セーフモードを解除する", "Turn off Safe Mode"), systemImage: "shield.slash")
                                .foregroundStyle(.blue)
                        }
                    } else {
                        Button(appText("セーフモードに戻す", "Turn on Safe Mode"), systemImage: "checkmark.shield") {
                            mode = .safe
                        }
                        .tint(.blue)
                    }
                } header: {
                    Text(mode.title).textCase(nil)
                } footer: {
                    if mode == .safe {
                        Text(appText("ADA・CNTの送信、ステーキング委任、DRep委任、報酬引き出し、ステーク登録解除に限り署名できます。",
                                     "Only ADA and CNT transfers, stake pool delegation, DRep delegation, reward withdrawals and stake key deregistration are allowed."))
                    } else {
                        Text(appText("スマートコントラクトなどを含む取引にも署名できます。",
                                     "You can also sign transactions involving smart contracts and other operations."))
                    }
                }
            }
            .navigationTitle(appText("設定", "Settings"))
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(appText("戻る", "Back")) { dismiss() }
                }
            }
            .sheet(item: $transfer) { transfer in
                if #available(iOS 26.0, *) {
                    VaultMigrationView(entries: transfer.entries, authentication: authentication)
                }
            }
        }
    }
}

struct DisableSafeModeView: View {
    @Environment(\.dismiss) private var dismiss
    @Binding var mode: SigningMode
    @State private var acknowledged = false

    var body: some View {
        Form {
            Section {
                Label(appText("署名できる取引が増えます", "More transactions can be signed"),
                      systemImage: "exclamationmark.triangle.fill")
                    .font(.headline)
                    .foregroundStyle(.orange)
                Text(appText("通常モードでは、メタデータ付き送金、CNTの発行・焼却、スマートコントラクトなどにも署名できます。",
                             "Normal Mode also allows transfers with metadata, CNT minting and burning, and smart contracts."))
            }
            Section(appText("署名前に確認すること", "Before you sign")) {
                Text(appText("スマートコントラクトの実行結果はオフラインでは確認できません。意図しない相手に資産を送ったり、実行に失敗して担保を失ったりするおそれがあります。",
                             "Smart contract execution cannot be verified offline. Assets may go to an unintended recipient, or a failed script may consume collateral."))
                Text(appText("入力明細が一部ない取引は、リスクを確認すると部分署名できます。支出総額が分からず、想定外の資産を失うおそれがあります。",
                             "Partial signing is available after a separate risk confirmation when some input details are missing. Total spending is unknown and you could lose additional assets."))
                Text(appText("すべての送金先、金額、トークンの増減、担保とその返却先を確認してください。内容が分からない取引には署名しないでください。",
                             "Check every recipient, amount, token change, collateral input and return address. Do not sign a transaction you do not understand."))
            }
            Section {
                Toggle(appText("リスクを理解しました", "I understand the risks"), isOn: $acknowledged)
                Button(appText("セーフモードを解除する", "Turn off Safe Mode"), role: .destructive) {
                    guard acknowledged else { return }
                    mode = .normal
                    dismiss()
                }
                .disabled(!acknowledged)
            } footer: {
                Text(appText("通常モードはアプリの再起動後も続きます。設定からいつでもセーフモードに戻せます。",
                             "Normal Mode stays on after restarting the app. You can turn Safe Mode back on in Settings."))
            }
        }
        .navigationTitle(appText("セーフモードの解除", "Turn off Safe Mode"))
        .navigationBarTitleDisplayMode(.inline)
    }
}

struct AttemptsLabel: View {
    @ObservedObject var authentication: StartupAuthentication

    var body: some View {
        Text(appText("パスワードを試せる残り回数は\(authentication.remainingAttempts)回です。", "Password attempts remaining – \(authentication.remainingAttempts)"))
            .font(.footnote)
            .foregroundStyle(.secondary)
    }
}

private struct ChangePasswordView: View {
    @Environment(\.dismiss) private var dismiss
    let authentication: StartupAuthentication
    @State private var input = AppPasswordInput()
    @State private var error: String?

    var body: some View {
        Form {
            Section {
                AppPasswordField(input: $input, field: .current)
                AttemptsLabel(authentication: authentication)
            } footer: {
                Text(appText("5回連続で間違えると、保管済みの秘密鍵と認証設定が消去されます。", "Five consecutive incorrect passwords will erase saved private keys and authentication settings."))
            }
            Section(appText("半角数字4〜12桁", "4 to 12 digits (0–9)")) {
                AppPasswordField(input: $input, field: .new)
                    .disabled(!AppPassword.isValid(input[.current]))
                AppPasswordField(input: $input, field: .confirmation)
                    .disabled(!AppPassword.isValid(input[.current]) || !AppPassword.isValid(input[.new]))
                if input.mismatch {
                    Text(appText("確認入力が一致しません。", "The entries do not match.")).foregroundStyle(.red)
                }
            }
            if let error { Text(error).foregroundStyle(.red) }
            Button(appText("決定", "Confirm"), action: submit)
                .disabled(!AppPassword.isValid(input[.current]) || !input.newPasswordMatches)
        }
        .appPasswordKeypad($input, onSubmit: submit)
        .navigationTitle(appText("パスワードの変更", "Change password"))
        .navigationBarTitleDisplayMode(.inline)
        .navigationBarBackButtonHidden()
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button(appText("キャンセル", "Cancel")) { dismiss() }
            }
        }
    }

    private func submit() {
        guard AppPassword.isValid(input[.current]), input.newPasswordMatches else { return }
        switch authentication.changePassword(
            current: input[.current], new: input[.new], confirmation: input[.confirmation]
        ) {
        case .approved:
            input.clear()
            dismiss()
        case .rejected(let message):
            error = message
            input.retry(.current)
        }
    }
}

private struct FaceIDSettingsView: View {
    @Environment(\.dismiss) private var dismiss
    @ObservedObject var authentication: StartupAuthentication
    @State private var error: String?

    var body: some View {
        Form {
            Toggle(appText("Face IDを有効にする", "Enable Face ID"), isOn: Binding(
                get: { authentication.faceIDEnabled },
                set: { enabled in
                    switch authentication.changeFaceID(enabled) {
                    case .approved: dismiss()
                    case .rejected(let message): error = message
                    }
                }
            ))
            if let error { Text(error).foregroundStyle(.red) }
        }
        .navigationBarBackButtonHidden()
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button(appText("戻る", "Back")) { dismiss() }
            }
        }
        .navigationTitle(appText("Face IDの設定", "Face ID settings"))
        .navigationBarTitleDisplayMode(.inline)
    }
}
