import SwiftUI

struct TransactionSigningControls: View {
    let keys: [PrivateKeyVault.Entry]
    @ObservedObject var session: TransactionSigningSession
    @ObservedObject var authentication: StartupAuthentication
    @State private var password = ""

    var body: some View {
        NavigationStack {
            Form { controls }
                .navigationTitle(appText("署名する鍵の選択と承認", "Select a key and approve"))
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button(appText("戻る", "Back")) {
                            password = ""
                            session.backToReview()
                            authentication.cancelFaceID()
                        }
                    }
                }
        }
    }

    private var controls: some View {
        Section(appText("署名承認", "Signing approval")) {
            if keys.isEmpty {
                Text(appText("保管庫に選択できる秘密鍵がありません。", "No keys are available in the vault."))
            } else {
                Picker(appText("署名する鍵", "Signing key"), selection: $session.keyID) {
                    Text(appText("選択してください", "Select a key")).tag(Optional<UUID>.none)
                    ForEach(keys) { key in
                        Text(key.name).tag(Optional(key.id))
                    }
                }
                .disabled(session.keepDuringFaceID)
                .onChange(of: session.keyID) { _, _ in password = "" }

                if authentication.signingFaceIDAvailable {
                    Button(appText("Face IDで承認して署名", "Approve and sign with Face ID"), systemImage: "faceid") {
                        password = ""
                        Task { await session.approveFaceID(authentication: authentication) }
                    }
                    .disabled(session.keyID == nil || session.keepDuringFaceID)
                }

                SecureField(appText("アプリパスワード", "App password"), text: $password)
                    #if os(iOS)
                    .keyboardType(.numberPad)
                    #endif
                    .disabled(session.keepDuringFaceID)
                AttemptsLabel(authentication: authentication)
                Button(appText("パスワードで承認して署名", "Approve and sign with password")) {
                    session.approvePassword(password, authentication: authentication)
                    password = ""
                }
                .disabled(session.keyID == nil || session.keepDuringFaceID || !AppPassword.isValid(password))
                Text(appText("パスワードの照合に5回連続で失敗すると、保管済みの秘密鍵と認証設定が消去されます。", "Five consecutive incorrect passwords will erase saved private keys and authentication settings."))
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            if let errorMessage = session.errorMessage {
                Text(errorMessage).foregroundStyle(.red)
            }
        }
    }
}
