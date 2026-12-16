import SwiftUI

struct AddWalletView: View {
    private enum Action: String, Identifiable {
        case create, restore, receive
        var id: Self { self }
    }

    @Environment(\.dismiss) private var dismiss
    let authentication: StartupAuthentication
    let canCancel: Bool
    let onRegistered: () -> Void
    @State private var action: Action?
    @State private var registered = false

    var body: some View {
        NavigationStack {
            List {
                Button(appText("新規にウォレットを作成する", "Create a new wallet"), systemImage: "plus.circle") { action = .create }
                Button(appText("シードフレーズから復元する", "Restore from a seed phrase"), systemImage: "key") { action = .restore }
                if #available(iOS 26.0, *) {
                    Button(appText("別のiPhoneから鍵を受け取る", "Receive keys from another iPhone"), systemImage: "qrcode.viewfinder") {
                        action = .receive
                    }
                }
            }
            .navigationTitle(appText("ウォレットを追加する", "Add a wallet"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                if canCancel {
                    ToolbarItem(placement: .cancellationAction) {
                        Button(appText("キャンセル", "Cancel")) { dismiss() }
                    }
                }
            }
            .sheet(item: $action, onDismiss: {
                // Wait until the receiver closes the receipt QR before leaving 1.4.
                if registered {
                    registered = false
                    onRegistered()
                }
            }) { choice in
                switch choice {
                case .create, .restore:
                    NavigationStack {
                        SeedEnrollmentView(creating: choice == .create) {
                            registered = true
                            action = nil
                        }
                        .toolbar {
                            ToolbarItem(placement: .cancellationAction) {
                                Button(appText("キャンセル", "Cancel")) { action = nil }
                            }
                        }
                    }
                case .receive:
                    if #available(iOS 26.0, *) {
                        VaultMigrationView(entries: [], authentication: authentication, receiveOnly: true) {
                            registered = true
                        }
                    }
                }
            }
        }
    }
}
