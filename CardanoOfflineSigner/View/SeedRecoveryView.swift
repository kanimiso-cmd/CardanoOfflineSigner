import SwiftUI

// A transient key belongs only to the naming step. Never put key data in a
// navigation path, scene restoration, or preferences.
private final class PendingWalletKey {
    private var root: Data

    init(_ root: Data) { self.root = root }

    func save(name: String) throws {
        _ = try PrivateKeyVault.live().save(root: root, name: name)
    }

    func clear() {
        root.resetBytes(in: root.startIndex..<root.endIndex)
        root.removeAll()
    }

    deinit { root.resetBytes(in: root.startIndex..<root.endIndex) }
}

struct SeedEnrollmentView: View {
    private enum Step {
        case display, source, words, choice, passphrase, name
    }

    private enum Source {
        case standard, trezor, ledger

        var name: String {
            switch self {
            case .standard: appText("Cardano標準", "Standard Cardano")
            case .trezor: "Trezor T"
            case .ledger: "Ledger Nano"
            }
        }

        var formats: [SeedRecovery.Format] {
            switch self {
            case .standard: [.cardano15, .cardano24]
            case .trezor: [.trezor12, .trezor24]
            case .ledger: [.ledger24]
            }
        }
    }

    let creating: Bool
    let backupEntry: PrivateKeyVault.Entry?
    let onRegistered: () -> Void
    @State private var step: Step
    @State private var source: Source = .standard
    @State private var format: SeedRecovery.Format = .cardano24
    @State private var backup: SeedBackup?
    @State private var input = SeedWordInput()
    @State private var pending: PendingWalletKey?
    @State private var name = ""
    @State private var error: String?
    @State private var matches: Bool?

    init(creating: Bool, backupEntry: PrivateKeyVault.Entry? = nil, onRegistered: @escaping () -> Void) {
        self.creating = creating
        self.backupEntry = backupEntry
        self.onRegistered = onRegistered
        _step = State(initialValue: creating ? .display : .source)
    }

    var body: some View {
        ScrollViewReader { scroll in
            Form {
                if let backupEntry { LabeledContent(appText("照合対象の鍵", "Key to verify"), value: backupEntry.name) }
                if !creating && step != .source {
                    LabeledContent(appText("復元元", "Original wallet"), value: source.name)
                }
                switch step {
                case .display:
                    if let backup {
                        SeedGenerationView(backup: backup) { step = .words }
                    } else {
                        Button(appText("24語を生成", "Generate 24 words"), action: generate)
                    }
                case .source:
                    Section(appText("ウォレットの種類", "Wallet type")) {
                        Button(appText("Cardano標準ウォレット（Daedalus、Yoroiなど）", "Standard Cardano wallet (Daedalus, Yoroi, etc.)")) { select(.standard) }
                        Button("Trezor T") { select(.trezor) }
                        Button(appText("Ledger Nanoシリーズ", "Ledger Nano series")) { select(.ledger) }
                    }
                case .words:
                    if creating {
                        Text(appText("控えた24語を、先頭から順に入力してください。", "Enter all 24 words from your backup in order."))
                    } else if source.formats.count > 1 {
                        Picker(appText("語数", "Word count"), selection: $format) {
                            ForEach(source.formats) { option in
                                Text(appText("\(option.wordCount)語", "\(option.wordCount) words")).tag(option)
                            }
                        }
                        .pickerStyle(.segmented)
                        .onChange(of: format) { _, _ in
                            input = SeedWordInput()
                            error = nil
                        }
                    }
                    SeedWordEntry(input: $input, wordCount: format.wordCount, scroll: scroll)
                        .onChange(of: input.words) { _, _ in error = nil }
                    Button(appText("確認", "Verify"), action: verifyWords)
                        .disabled(!input.isComplete(wordCount: format.wordCount))
                    if creating {
                        Button(appText("生成した単語を表示し直す", "Show the generated words again")) {
                            input = SeedWordInput()
                            backup?.resetConfirmation()
                            error = nil
                            step = .display
                        }
                    } else {
                        Button(appText("復元元を選び直す", "Choose a different wallet type")) {
                            input = SeedWordInput()
                            error = nil
                            step = .source
                        }
                    }
                case .choice:
                    Text(creating ? appText("パスフレーズを設定しますか？", "Would you like to set a passphrase?") : appText("パスフレーズの設定はありましたか？", "Did you use a passphrase?"))
                        .font(.headline)
                    Button(creating ? appText("する", "Set a passphrase") : appText("あった", "Yes")) {
                        error = nil
                        step = .passphrase
                    }
                    Button(creating ? appText("しない", "Skip") : appText("なかった", "No")) { derive(passphrase: "", confirmation: "") }
                    Button(appText("単語の入力に戻る", "Return to word entry")) {
                        backup?.resetConfirmation()
                        error = nil
                        step = .words
                    }
                case .passphrase:
                    WalletPassphraseFields(creating: creating, onConfirm: derive)
                    Button(appText("戻る", "Back"), action: returnToChoice)
                case .name:
                    TextField(appText("ウォレット名", "Wallet name"), text: $name)
                    Button(appText("決定", "Confirm"), action: save)
                        .disabled(name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || pending == nil)
                    Button(appText("パスフレーズの選択に戻る", "Return to passphrase options"), action: returnToChoice)
                }
                if let error { Text(error).foregroundStyle(.red) }
            }
            .id(step)
        }
        .navigationTitle(title)
        .navigationBarTitleDisplayMode(.inline)
        .onAppear {
            if creating && step == .display && backup == nil { generate() }
        }
        .onDisappear { clear() }
        .alert(matches == true ? appText("照合結果：一致", "Backup matches") : appText("照合結果：不一致", "Backup does not match"),
               isPresented: Binding(get: { matches != nil }, set: { if !$0 { matches = nil } })) {
            Button(appText("閉じる", "Close"), role: .cancel) { onRegistered() }
        } message: {
            Text(matches == true
                ? appText("入力したシードフレーズとパスフレーズは、選んだ鍵と一致しました。", "The seed phrase and passphrase match the selected key.")
                : appText("選んだ鍵と一致しませんでした。ウォレットの種類、単語の順番、パスフレーズを確認してください。", "The backup does not match the selected key. Check the wallet type, word order, and passphrase."))
        }
    }

    private var title: String {
        if backupEntry != nil { return appText("シードフレーズのバックアップ確認", "Verify the seed phrase backup") }
        switch step {
        case .source: return appText("復元元の選択", "Select the original wallet")
        case .display: return appText("新しいシードフレーズ", "New seed phrase")
        case .words: return creating ? appText("控えの確認", "Verify your backup") : appText("シードフレーズから復元する", "Restore from a seed phrase")
        case .choice, .passphrase: return appText("パスフレーズ", "Passphrase")
        case .name: return appText("ウォレット名", "Wallet name")
        }
    }

    private func generate() {
        do {
            backup = try SeedBackup()
            error = nil
        } catch {
            self.error = appText("安全な乱数を取得できなかったため、シードフレーズを生成できませんでした。", "Secure randomness was unavailable. The seed phrase could not be generated.")
        }
    }

    private func select(_ source: Source) {
        self.source = source
        format = source.formats[0]
        step = .words
    }

    private func verifyWords() {
        guard input.isComplete(wordCount: format.wordCount) else { return }
        if creating {
            guard backup?.confirm(input.words) == true else {
                error = appText("24語が一致しません。控えた単語と順番を確認してください。", "The 24 words do not match. Check the words and their order.")
                return
            }
        } else {
            do {
                try SeedRecovery.validate(words: input.words, format: format)
            } catch {
                self.error = appText("シードフレーズを検証できません。単語、語数、順番を確認してください。", "Could not validate the seed phrase. Check the words, word count, and order.")
                return
            }
        }
        error = nil
        step = .choice
    }

    private func derive(passphrase: String, confirmation: String) {
        guard pending == nil, (step == .choice && passphrase.isEmpty)
                || (step == .passphrase && !passphrase.isEmpty) else { return }
        do {
            if let entry = backupEntry {
                let result = try SeedBackupVerification.matches(
                    words: input.words, format: format, passphrase: passphrase,
                    vault: PrivateKeyVault.live(), id: entry.id
                )
                clear()
                step = .source
                matches = result
                return
            }
            if creating {
                guard let backup else { return }
                let protection: SeedBackup.Protection = passphrase.isEmpty
                    ? .withoutPassphrase : .withPassphrase(passphrase, confirmation: confirmation)
                pending = PendingWalletKey(try backup.confirmedRoot(protection: protection))
            } else {
                pending = PendingWalletKey(try SeedRecovery.restore(
                    words: input.words, format: format, passphrase: passphrase
                ))
            }
            error = nil
            step = .name
        } catch {
            self.error = backupEntry == nil ? appText("秘密鍵を生成できませんでした。", "Could not generate the private key.") : appText("照合対象の鍵を読み出せませんでした。", "Could not read the key to verify.")
        }
    }

    private func save() {
        guard let pending, step == .name else { return }
        do {
            try pending.save(name: name)
            clear()
            onRegistered()
        } catch PrivateKeyVaultError.keychain {
            error = appText("秘密鍵を登録できません。端末パスコードが設定されていることを確認してください。", "Could not save the key. Make sure your iPhone passcode is enabled.")
        } catch {
            self.error = appText("秘密鍵を保管庫に登録できませんでした。", "Could not save the private key in the vault.")
        }
    }

    private func returnToChoice() {
        pending?.clear()
        pending = nil
        name = ""
        error = nil
        step = .choice
    }

    private func clear() {
        pending?.clear()
        pending = nil
        input = SeedWordInput()
        backup = nil
        name = ""
        error = nil
    }
}

private struct WalletPassphraseFields: View {
    let creating: Bool
    let onConfirm: (String, String) -> Void
    @State private var passphrase = ""
    @State private var confirmation = ""

    var body: some View {
        Section {
            SecureField(appText("パスフレーズ", "Passphrase"), text: $passphrase)
            if creating {
                SecureField(appText("パスフレーズを再入力", "Reenter passphrase"), text: $confirmation)
                Text(appText("半角英数字・記号・スペースで最大\(SeedBackup.maximumPassphraseLength)文字です。復元に必要なので、24語とは別に控えてください。", "Use up to \(SeedBackup.maximumPassphraseLength) ASCII letters, digits, symbols, or spaces. You need the passphrase for recovery. Keep it separate from your 24 words."))
                if !passphrase.isEmpty && !SeedBackup.isSupportedPassphrase(passphrase) {
                    Text(appText("使用できない文字が含まれているか、文字数が上限を超えています。", "The passphrase is too long or contains unsupported characters.")).foregroundStyle(.red)
                } else if !confirmation.isEmpty && !passphrase.utf8.elementsEqual(confirmation.utf8) {
                    Text(appText("確認入力が一致しません。", "The entries do not match.")).foregroundStyle(.red)
                }
            } else {
                Text(appText("復元元と異なるパスフレーズを入力すると、別の鍵が復元されます。", "Entering a different passphrase will restore a different key."))
            }
            Button(appText("決定", "Confirm")) { onConfirm(passphrase, confirmation) }
                .disabled(passphrase.isEmpty || (creating && !SeedBackup.Protection.withPassphrase(
                    passphrase, confirmation: confirmation
                ).isValid))
        }
        .autocorrectionDisabled()
        .textInputAutocapitalization(.never)
        .keyboardType(creating ? .asciiCapable : .default)
    }
}
