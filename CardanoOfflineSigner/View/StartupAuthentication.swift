import Combine
import LocalAuthentication
import SwiftUI

@MainActor
final class StartupAuthentication: ObservableObject {
    enum State: Equatable {
        case checking
        case setup
        case login(remaining: Int, offersFaceID: Bool)
        case locked
        case eraseIncomplete
        case unavailable
        case authenticated
    }

    @Published private(set) var state: State = .checking
    @Published private(set) var isCheckingFaceID = false
    @Published private(set) var feedback: String?
    @Published private(set) var remainingAttempts = AppPassword.maximumFailures
    @Published private(set) var faceIDEnabled = false
    @Published private(set) var resetCount = 0
    private var attemptedAutomaticLogin = false
    private let erase: VaultErase
    private var password: AppPassword { erase.password }
    private var context: LAContext?
    convenience init() {
        self.init(erase: .live())
    }

    init(erase: VaultErase) {
        self.erase = erase
    }

    var canUseFaceID: Bool {
        let context = LAContext()
        return context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
            && context.biometryType == .faceID
    }

    func loadIfNeeded() {
        guard state == .checking else { return }
        readStoredState()
    }

    func relock() {
        cancelFaceID()
        feedback = nil
        attemptedAutomaticLogin = false
        state = .checking
    }

    func cancelFaceID() {
        context?.invalidate()
        context = nil
        isCheckingFaceID = false
    }

    func setUp(_ value: String, confirmation: String, enableFaceID: Bool) {
        guard state == .setup else { return }
        do {
            guard !enableFaceID || canUseFaceID else {
                feedback = appText("Face IDを利用できません。", "Face ID is unavailable.")
                return
            }
            guard try password.setUp(
                value, confirmation: confirmation, allowsFaceID: enableFaceID
            ) else {
                feedback = appText("半角数字4〜12桁を入力し、確認用にも同じ番号を入力してください。", "Enter 4 to 12 digits (0–9) and enter the same number again.")
                return
            }
            faceIDEnabled = enableFaceID
            remainingAttempts = AppPassword.maximumFailures
            feedback = nil
            state = .authenticated
        } catch {
            state = .unavailable
        }
    }

    func enterPassword(_ value: String) {
        guard case .login = state, !isCheckingFaceID else { return }
        do {
            switch try password.verify(value) {
            case .accepted:
                feedback = nil
                remainingAttempts = AppPassword.maximumFailures
                state = .authenticated
            case .invalidFormat:
                feedback = appText("半角数字4〜12桁を入力してください。", "Enter 4 to 12 digits (0–9).")
            case .incorrect:
                feedback = appText("パスワードが違います。", "Incorrect password.")
                readStoredState()
            case .locked:
                feedback = nil
                state = .locked
            case .erasePending:
                finishPendingErase()
            }
        } catch {
            state = .unavailable
        }
    }

    func tryAutomaticLogin() {
        guard case .login(_, true) = state, !attemptedAutomaticLogin else { return }
        attemptedAutomaticLogin = true
        // The system prompt can temporarily make the scene inactive.
        Task { await authenticateWithFaceID() }
    }

    private func authenticateWithFaceID() async {
        guard attemptedAutomaticLogin, case .login(_, true) = state else { return }
        guard let accepted = await evaluateFaceID(reason: appText("CardanoOfflineSignerを開くために認証します。", "Authenticate to open Cardano Offline Signer.")) else { return }
        if accepted {
            do {
                guard try password.completeFaceIDAuthentication() else {
                    readStoredState()
                    return
                }
                remainingAttempts = AppPassword.maximumFailures
                state = .authenticated
            } catch {
                state = .unavailable
            }
        } else {
            feedback = appText("アプリパスワードを入力してください。", "Enter your app password.")
        }
    }

    enum Authorization {
        case approved
        case rejected(String)
    }

    var signingFaceIDAvailable: Bool {
        guard state == .authenticated,
              case .ready(_, true)? = try? password.state() else { return false }
        // Keep the Face ID button mounted while the system prompt is visible.
        return isCheckingFaceID || canUseFaceID
    }

    func authorizeWithAppPassword(_ value: String) -> Authorization {
        authorize { try password.verify(value) }
    }

    func changePassword(current: String, new: String, confirmation: String) -> Authorization {
        authorize { try password.change(current: current, new: new, confirmation: confirmation) }
    }

    func changeFaceID(_ enabled: Bool) -> Authorization {
        guard state == .authenticated, !isCheckingFaceID, !enabled || canUseFaceID else {
            return .rejected(appText("Face IDを利用できません。", "Face ID is unavailable."))
        }
        do {
            try password.setFaceID(enabled)
            faceIDEnabled = enabled
            return .approved
        } catch {
            return .rejected(appText("Face IDの設定を保存できませんでした。", "Could not save your Face ID setting."))
        }
    }

    private func authorize(_ check: () throws -> AppPassword.Attempt) -> Authorization {
        guard state == .authenticated, !isCheckingFaceID else {
            return .rejected(appText("操作を承認できませんでした。", "Could not approve the operation."))
        }
        do {
            switch try check() {
            case .accepted:
                remainingAttempts = AppPassword.maximumFailures
                return .approved
            case .invalidFormat:
                return .rejected(appText("半角数字4〜12桁を入力してください。", "Enter 4 to 12 digits (0–9)."))
            case .incorrect(let remaining):
                remainingAttempts = remaining
                return .rejected(appText("パスワードが違います。残り\(remaining)回です。", "Incorrect password. Attempts remaining – \(remaining)"))
            case .locked:
                state = .locked
            case .erasePending:
                finishPendingErase()
            }
        } catch {
            state = .unavailable
        }
        return .rejected(appText("操作を承認できませんでした。", "Could not approve the operation."))
    }

    func authorizeSigningWithFaceID() async -> Authorization {
        guard signingFaceIDAvailable,
              await evaluateFaceID(reason: appText("確認したCardano取引への署名を承認します。", "Approve signing the Cardano transaction you reviewed.")) == true,
              state == .authenticated else {
            return .rejected(appText("Face IDで承認できませんでした。アプリパスワードでも続行できます。", "Face ID approval failed. You can use your app password."))
        }
        do {
            if try password.completeFaceIDAuthentication() {
                remainingAttempts = AppPassword.maximumFailures
                return .approved
            }
            readStoredState()
        } catch {
            state = .unavailable
        }
        return .rejected(appText("署名を承認できませんでした。", "Could not approve signing."))
    }

    private func evaluateFaceID(reason: String) async -> Bool? {
        guard !isCheckingFaceID else { return nil }
        let attempt = LAContext()
        attempt.localizedFallbackTitle = ""
        guard attempt.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil),
              attempt.biometryType == .faceID else { return false }

        context = attempt
        isCheckingFaceID = true
        feedback = nil
        let accepted = (try? await attempt.evaluatePolicy(
            .deviceOwnerAuthenticationWithBiometrics, localizedReason: reason
        )) == true
        guard context === attempt else { return nil }
        cancelFaceID()
        return accepted
    }

    func retryErase() {
        guard state == .eraseIncomplete else { return }
        finishPendingErase()
    }

    private func finishPendingErase() {
        cancelFaceID()
        feedback = nil
        do {
            if try erase.resumeIfPending() {
                faceIDEnabled = false
                remainingAttempts = AppPassword.maximumFailures
                attemptedAutomaticLogin = false
                resetCount += 1
                state = .setup
            } else {
                readStoredState()
            }
        } catch {
            state = .eraseIncomplete
        }
    }

    private func readStoredState() {
        do {
            switch try password.state() {
            case .needsSetup: state = .setup
            case let .ready(remaining, enabled):
                remainingAttempts = remaining
                faceIDEnabled = enabled
                state = .login(remaining: remaining, offersFaceID: enabled && canUseFaceID)
            case .locked: state = .locked
            case .erasePending: finishPendingErase()
            }
        } catch {
            state = .unavailable
        }
    }
}

struct StartupAuthenticationView: View {
    @ObservedObject var authentication: StartupAuthentication
    @State private var input = AppPasswordInput()
    @State private var enableFaceID = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Label(authentication.state == .setup ? appText("アプリパスワード設定", "Set an app password") : appText("ログイン", "Log in"), systemImage: "lock")
                    .font(.title2.bold())
                    .accessibilityAddTraits(.isHeader)

                switch authentication.state {
                case .checking:
                    ProgressView(appText("認証設定を確認中…", "Checking authentication settings…"))
                case .setup:
                    Text(appText("ログインと署名承認に使う半角数字4〜12桁を設定してください。5回連続で間違えると、保管済みの秘密鍵と認証設定が消去されます。", "Choose 4 to 12 digits (0–9) for login and signing. Five consecutive incorrect passwords will erase saved private keys and authentication settings."))
                    AppPasswordField(input: $input, field: .new)
                    AppPasswordField(input: $input, field: .confirmation)
                        .disabled(!AppPassword.isValid(input[.new]))
                    if input.mismatch {
                        Text(appText("確認入力が一致しません。", "The entries do not match.")).foregroundStyle(.red)
                    }
                    if authentication.canUseFaceID {
                        Toggle(appText("Face IDを使用する", "Use Face ID"), isOn: $enableFaceID)
                    }
                    Button(appText("決定", "Confirm"), action: submit)
                        .buttonStyle(.borderedProminent)
                        .disabled(!input.newPasswordMatches)
                case let .login(remaining, _):
                    if authentication.isCheckingFaceID {
                        ProgressView(appText("Face IDで認証中…", "Authenticating with Face ID…"))
                    } else {
                        AppPasswordField(input: $input)
                        Button(appText("ログイン", "Log in"), action: submit)
                            .buttonStyle(.borderedProminent)
                            .disabled(!AppPassword.isValid(input[.password]))
                        Text(appText("パスワードを試せる残り回数は\(remaining)回です。", "Password attempts remaining – \(remaining)"))
                        Text(appText("5回連続で間違えると、保管済みの秘密鍵と認証設定が消去されます。", "Five consecutive incorrect passwords will erase saved private keys and authentication settings."))
                            .foregroundStyle(.secondary)
                    }
                case .locked:
                    Text(appText("パスワードの照合に5回連続で失敗したため、アプリはロックされています。", "The app is locked after five consecutive incorrect passwords."))
                case .eraseIncomplete:
                    Text(appText("アプリの初期化が完了していません。消去が完了するまで署名機は使えません。", "The reset is incomplete. The signer is unavailable until erasure finishes."))
                    Button(appText("消去を再開", "Resume erasure")) { authentication.retryErase() }
                        .buttonStyle(.borderedProminent)
                case .unavailable:
                    Text(appText("認証情報にアクセスできません。端末のロックを解除した状態でアプリを開き直してください。", "Cannot access authentication data. Unlock your iPhone and reopen the app."))
                case .authenticated:
                    EmptyView()
                }

                if let feedback = authentication.feedback {
                    Text(feedback).foregroundStyle(.secondary)
                }
            }
            .frame(maxWidth: 480, alignment: .leading)
            .padding(24)
            .frame(maxWidth: .infinity)
        }
        .appPasswordKeypad($input, onSubmit: submit)
        .onAppear {
            authentication.loadIfNeeded()
            authentication.tryAutomaticLogin()
        }
    }

    private func submit() {
        switch authentication.state {
        case .setup:
            guard input.newPasswordMatches else { return }
            authentication.setUp(input[.new], confirmation: input[.confirmation], enableFaceID: enableFaceID)
            input.clear()
        case .login:
            guard !authentication.isCheckingFaceID, AppPassword.isValid(input[.password]) else { return }
            authentication.enterPassword(input[.password])
            if case .login = authentication.state {
                input.retry()
            } else {
                input.clear()
            }
        default:
            input.clear()
        }
    }
}
