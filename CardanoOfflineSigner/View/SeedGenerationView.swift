import SwiftUI

struct SeedGenerationView: View {
    let backup: SeedBackup
    let onRecorded: () -> Void

    var body: some View {
        Section {
            Text(appText("24語すべてを順番に書き写し、紙やスチールウォレットで保管してください。", "Record all 24 words in order on paper or a steel backup."))
            Text(appText("スマートフォンやPCへのメモ、カメラでの撮影はシードフレーズが漏れるおそれがあります。", "Storing notes on a phone or computer or taking photos can expose your seed phrase."))
                .foregroundStyle(.secondary)
        }
        Section(appText("シードフレーズ", "Seed phrase")) {
            LazyVGrid(columns: [GridItem(.adaptive(minimum: 128), alignment: .leading)], alignment: .leading) {
                ForEach(backup.words.indices, id: \.self) { index in
                    HStack(spacing: 6) {
                        Text("\(index + 1).").monospacedDigit().foregroundStyle(.secondary)
                        Text(backup.words[index])
                    }
                }
            }
            Button(appText("書き写したので確認へ進む", "I've recorded the words. Continue"), action: onRecorded)
        }
    }
}
