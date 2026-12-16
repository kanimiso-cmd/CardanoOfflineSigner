import SwiftUI

struct AddressMemoEditor: View {
    let address: String
    let onSaved: ([String: String]) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var name: String
    @State private var errorMessage: String?

    init(address: String, name: String, onSaved: @escaping ([String: String]) -> Void) {
        self.address = address
        self.onSaved = onSaved
        _name = State(initialValue: name)
    }

    var body: some View {
        NavigationStack {
            Form {
                TextField(appText("送金先の名前", "Destination name"), text: $name)
                Text(address)
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                if let errorMessage { Text(errorMessage).foregroundStyle(.red) }
                Text(appText("名前を空欄で保存すると、このアドレスのメモを削除します。", "Save with an empty name to delete this address memo."))
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            .navigationTitle(appText("送金先メモ", "Address memo"))
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(appText("キャンセル", "Cancel")) { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(appText("保存", "Save"), action: save)
                }
            }
        }
    }

    private func save() {
        do {
            onSaved(try AddressMemoStore.live().save(name, for: address))
            dismiss()
        } catch {
            errorMessage = appText("送金先メモを保存できませんでした。", "Could not save the address memo.")
        }
    }
}
