import SwiftUI

struct SeedWordInput: Equatable {
    private(set) var words: [String] = []
    private(set) var editingIndex: Int?
    var wordInput = ""

    var position: Int { editingIndex ?? words.count }

    func isComplete(wordCount: Int) -> Bool {
        editingIndex == nil && words.count == wordCount
    }

    mutating func accept(_ value: String, wordCount: Int) {
        guard position < wordCount, SeedRecovery.isWord(value) else { return }
        let word = SeedRecovery.normalizedWord(value)
        if let editingIndex {
            words[editingIndex] = word
            self.editingIndex = nil
        } else {
            words.append(word)
        }
        wordInput = ""
    }

    mutating func edit(at index: Int) {
        guard words.indices.contains(index) else { return }
        editingIndex = index
        wordInput = words[index]
    }
}

struct SeedWordEntry: View {
    @Binding var input: SeedWordInput
    let wordCount: Int
    let scroll: ScrollViewProxy

    var body: some View {
        Section(appText("シードフレーズ", "Seed phrase")) {
            if input.position < wordCount {
                Text(appText("\(input.position + 1) / \(wordCount) 語目", "Word \(input.position + 1) of \(wordCount)"))
                    .id("seed-word-entry")
                TextField(appText("英単語を入力", "Enter an English word"), text: $input.wordInput)
                    .autocorrectionDisabled()
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    .keyboardType(.asciiCapable)
                    #endif
                    .onSubmit {
                        input.accept(input.wordInput, wordCount: wordCount)
                    }

                ForEach(SeedRecovery.suggestions(for: input.wordInput), id: \.self) { candidate in
                    Button(candidate) { input.accept(candidate, wordCount: wordCount) }
                }
            } else {
                Text(appText("\(wordCount)語の入力が完了しました。", "All \(wordCount) words entered."))
                    .id("seed-word-entry")
            }
        }

        if !input.words.isEmpty {
            Section(appText("入力済みの単語", "Entered words")) {
                LazyVGrid(columns: [GridItem(.adaptive(minimum: 128), alignment: .leading)], alignment: .leading) {
                    ForEach(input.words.indices, id: \.self) { index in
                        Button {
                            input.edit(at: index)
                            scroll.scrollTo("seed-word-entry", anchor: .top)
                        } label: {
                            HStack(spacing: 6) {
                                Text("\(index + 1).")
                                    .monospacedDigit()
                                    .foregroundStyle(.secondary)
                                Text(input.words[index])
                            }
                        }
                        .buttonStyle(.borderless)
                        .accessibilityHint(appText("タップして訂正", "Tap to correct"))
                    }
                }
            }
        }
    }
}
