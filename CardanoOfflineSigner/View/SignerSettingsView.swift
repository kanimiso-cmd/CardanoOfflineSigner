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
