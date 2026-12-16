import SwiftUI

enum AppLanguage: String {
    case english = "en"
    case japanese = "ja"

    static let preference = "interfaceLanguage"

    func text(_ japanese: String, _ english: String) -> String {
        self == .japanese ? japanese : english
    }

    static var selected: AppLanguage? {
        UserDefaults.standard.string(forKey: preference).flatMap(AppLanguage.init(rawValue:))
    }
}

// Only app-authored copy goes through this function. Names, memos, seed words
// and transaction data are always shown verbatim.
func appText(_ japanese: String, _ english: String) -> String {
    (AppLanguage.selected ?? .english).text(japanese, english)
}

struct LanguagePicker: View {
    @Binding var choice: AppLanguage

    var body: some View {
        Picker("Language", selection: $choice) {
            Text("English").tag(AppLanguage.english)
            Text("日本語").tag(AppLanguage.japanese)
        }
    }
}

struct LanguageSelectionView: View {
    @Binding var choice: AppLanguage
    let confirm: (AppLanguage) -> Void

    var body: some View {
        NavigationStack {
            Form {
                LanguagePicker(choice: $choice)
                    .pickerStyle(.inline)
                    .labelsHidden()
                Section {
                    Text(choice == .japanese
                         ? "このアプリを使用するには、iPhoneのパスコードを有効にしてください。"
                         : "This app requires a passcode on this iPhone.")
                    Button(choice == .japanese ? "決定" : "Confirm") { confirm(choice) }
                }
            }
            .navigationTitle("Language")
        }
    }
}
