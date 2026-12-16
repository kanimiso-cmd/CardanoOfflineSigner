import SwiftUI

struct PrivateKeyVaultView: View {
    private enum Operation: Identifiable {
        case scan(PrivateKeyVault.Entry)
        case display(PrivateKeyVault.Entry)
        case rename(PrivateKeyVault.Entry)
        case verifyBackup(PrivateKeyVault.Entry)
        case delete(PrivateKeyVault.Entry)
        case add

        var id: String {
            switch self {
            case .add: "add"
            case .scan(let entry): "scan-\(entry.id)"
            case .display(let entry): "display-\(entry.id)"
            case .verifyBackup(let entry): "verify-backup-\(entry.id)"
            case .rename(let entry): "rename-\(entry.id)"
            case .delete(let entry): "delete-\(entry.id)"
            }
        }
    }

    let authentication: StartupAuthentication
    @Environment(\.dismiss) private var dismiss
    @State private var entries: [PrivateKeyVault.Entry] = []
    @State private var icons: [UUID: WalletIdenticon] = [:]
    @State private var operation: Operation?
    @State private var message: String?

    var body: some View {
        NavigationStack {
            List {
                Button(appText("鍵を追加する", "Add a key"), systemImage: "plus") { operation = .add }

                if let message {
                    Text(message)
                } else if entries.isEmpty {
                    Text(appText("保管済みの秘密鍵はありません。", "There are no saved keys."))
                        .foregroundStyle(.secondary)
                }

                ForEach(entries) { entry in
                    HStack {
                        if let icon = icons[entry.id] {
                            VaultIdenticonView(icon: icon)
                        }
                        Text(entry.name)
                        Spacer()
                        Menu {
                            Menu(appText("ウォレットアプリに接続する", "Connect to a wallet app")) {
                                Button(appText("接続要求QRを読む", "Scan a connection request QR"), systemImage: "camera.viewfinder") {
                                    operation = .scan(entry)
                                }
                                Button(appText("公開鍵QRを表示する", "Show a public-key QR"), systemImage: "qrcode") {
                                    operation = .display(entry)
                                }
                            }
                            Button(appText("シードフレーズのバックアップ確認", "Verify the seed phrase backup"), systemImage: "checkmark.shield") {
                                operation = .verifyBackup(entry)
                            }
                            Button(appText("鍵の名前を変更する", "Rename the key"), systemImage: "pencil") {
                                operation = .rename(entry)
                            }
                            Button(appText("鍵を削除する", "Delete the key"), systemImage: "trash", role: .destructive) {
                                operation = .delete(entry)
                            }
                        } label: {
                            Image(systemName: "ellipsis")
                                .frame(minWidth: 44, minHeight: 44)
                        }
                        .accessibilityLabel(appText("\(entry.name)のメニュー", "More options for \(entry.name)"))
                    }
                }
                Section {
                    Text(appText("秘密鍵の保管には端末パスコードが必要です。端末パスコードを解除すると、保管済みの秘密鍵を読み出せなくなります。", "Keep your iPhone passcode enabled. If you turn it off, saved private keys will become inaccessible."))
                        .foregroundStyle(.secondary)
                }
            }
            .navigationTitle(appText("秘密鍵", "Private keys"))
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(appText("閉じる", "Close")) { dismiss() }
                }
            }
            .sheet(item: $operation, onDismiss: reload) { operation in
                switch operation {
                case .add:
                    AddWalletView(authentication: authentication, canCancel: true) {
                        self.operation = nil
                    }
                case .scan(let entry):
                    WalletConnectionQRView(entry: entry, scansRequest: true)
                case .display(let entry):
                    WalletConnectionQRView(entry: entry, scansRequest: false)
                case .verifyBackup(let entry):
                    NavigationStack {
                        SeedEnrollmentView(creating: false, backupEntry: entry) { self.operation = nil }
                            .toolbar {
                                ToolbarItem(placement: .cancellationAction) {
                                    Button(appText("閉じる", "Close")) { self.operation = nil }
                                }
                            }
                    }
                case .rename(let entry):
                    VaultRenameKeyView(entry: entry)
                case .delete(let entry):
                    VaultDeleteKeyView(entry: entry, authentication: authentication)
                }
            }
            .onAppear(perform: reload)
        }
    }

    private func reload() {
        do {
            let vault = try PrivateKeyVault.live()
            entries = try vault.list()
            if entries.isEmpty, operation == nil {
                dismiss()
                return
            }
            var loadedIcons: [UUID: WalletIdenticon] = [:]
            for entry in entries {
                loadedIcons[entry.id] = icons[entry.id] ?? (try? loadIcon(for: entry, vault: vault))
            }
            icons = loadedIcons
            message = nil
        } catch {
            message = appText("秘密鍵の一覧を読み込めませんでした。", "Could not load the list of private keys.")
        }
    }

    private func loadIcon(for entry: PrivateKeyVault.Entry, vault: PrivateKeyVault) throws -> WalletIdenticon? {
        var root = try vault.loadRoot(id: entry.id)
        defer { root.resetBytes(in: root.startIndex..<root.endIndex) }
        let path = CardanoAccountXPubProvider.Path(purpose: 1852, accountIndex: 0)
        let account = try CardanoAccountXPubProvider.derive(root: root, paths: [path]).first
        return account.flatMap { WalletIdenticon(accountXPub: $0.bytes) }
    }
}

private struct VaultIdenticonView: View {
    let icon: WalletIdenticon

    var body: some View {
        Canvas { context, size in
            let side = WalletIdenticon.side
            let width = size.width / CGFloat(side)
            let height = size.height / CGFloat(side)
            for (index, rgb) in icon.pixels.enumerated() {
                let rect = CGRect(
                    x: CGFloat(index % side) * width, y: CGFloat(index / side) * height,
                    width: width, height: height
                )
                let color = Color(
                    .sRGB,
                    red: Double((rgb >> 16) & 255) / 255,
                    green: Double((rgb >> 8) & 255) / 255,
                    blue: Double(rgb & 255) / 255
                )
                context.fill(Path(rect), with: .color(color))
            }
        }
        .frame(width: 28, height: 28)
        .accessibilityHidden(true)
    }
}

private struct VaultRenameKeyView: View {
    let entry: PrivateKeyVault.Entry
    @Environment(\.dismiss) private var dismiss
    @State private var name: String
    @State private var errorMessage: String?

    init(entry: PrivateKeyVault.Entry) {
        self.entry = entry
        _name = State(initialValue: entry.name)
    }

    var body: some View {
        NavigationStack {
            Form {
                TextField(appText("鍵の名前", "Key name"), text: $name)
                if let errorMessage { Text(errorMessage).foregroundStyle(.red) }
            }
            .navigationTitle(appText("鍵の名前を変更", "Rename key"))
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(appText("キャンセル", "Cancel")) { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(appText("保存", "Save")) { rename() }
                        .disabled(name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
    }

    private func rename() {
        do {
            try PrivateKeyVault.live().rename(id: entry.id, name: name)
            dismiss()
        } catch {
            errorMessage = appText("鍵の名前を変更できませんでした。", "Could not rename the key.")
        }
    }
}

private struct VaultDeleteKeyView: View {
    let entry: PrivateKeyVault.Entry
    let authentication: StartupAuthentication
    @Environment(\.dismiss) private var dismiss
    @State private var password = ""
    @State private var errorMessage: String?

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Text(appText("「\(entry.name)」を削除します。削除後は、このアプリから復元できません。", "Delete “\(entry.name)”? You cannot recover it from this app after deletion."))
                    SecureField(appText("アプリパスワード", "App password"), text: $password)
                        #if os(iOS)
                        .keyboardType(.numberPad)
                        #endif
                    AttemptsLabel(authentication: authentication)
                    if let errorMessage { Text(errorMessage).foregroundStyle(.red) }
                    Button(appText("承認して鍵を削除する", "Approve and delete key"), role: .destructive) { delete() }
                        .disabled(!AppPassword.isValid(password))
                } footer: {
                    Text(appText("アプリパスワードの照合に5回連続で失敗すると、保管済みのすべての秘密鍵と認証設定が消去されます。", "Five consecutive incorrect passwords will erase all saved keys and authentication settings."))
                }
            }
            .navigationTitle(appText("鍵の削除を確認", "Confirm key deletion"))
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(appText("キャンセル", "Cancel")) { dismiss() }
                }
            }
        }
    }

    private func delete() {
        defer { password = "" }
        switch authentication.authorizeWithAppPassword(password) {
        case .approved:
            do {
                try PrivateKeyVault.live().delete(id: entry.id)
                dismiss()
            } catch {
                errorMessage = appText("鍵の削除を完了できませんでした。もう一度お試しください。", "Could not finish deleting the key. Please try again.")
            }
        case .rejected(let message):
            errorMessage = message
        }
    }
}
