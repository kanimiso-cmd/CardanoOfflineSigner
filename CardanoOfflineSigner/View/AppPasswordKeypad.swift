import SwiftUI

private extension AppPasswordInput.Field {
    var title: String {
        switch self {
        case .password: appText("アプリパスワード", "App password")
        case .current: appText("現在のパスワード", "Current password")
        case .new: appText("新しいアプリパスワード", "New app password")
        case .confirmation: appText("確認用パスワード", "Confirm password")
        }
    }
}

// A button displays only the length. No system text input or last-digit preview.
struct AppPasswordField: View {
    @Binding var input: AppPasswordInput
    var field: AppPasswordInput.Field = .password
    var onFocus: () -> Void = {}

    var body: some View {
        let count = input[field].count
        let selected = input.active == field
        Button {
            onFocus()
            input.focus(field)
        } label: {
            HStack(spacing: 8) {
                Image(systemName: "lock.fill")
                    .font(.footnote)
                    .foregroundStyle(selected ? Color.accentColor : .secondary)
                Text(field.title)
                    .foregroundStyle(count == 0 ? .secondary : .primary)
                Spacer(minLength: 0)
                if count > 0 {
                    Text(verbatim: String(repeating: "●", count: count))
                        .font(.caption)
                        .lineLimit(1).minimumScaleFactor(0.6)
                        .privacySensitive()
                }
            }
            .padding(.horizontal, 10)
            .frame(maxWidth: .infinity, minHeight: 44)
            .background(.background, in: RoundedRectangle(cornerRadius: 10))
            .overlay {
                RoundedRectangle(cornerRadius: 10)
                    .strokeBorder(selected ? Color.accentColor : Color.secondary.opacity(0.32),
                                  lineWidth: selected ? 1.5 : 0.5)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(field.title)
        .accessibilityValue(appText("\(count)桁", "\(count) digits"))
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
}

extension View {
    func appPasswordKeypad(_ input: Binding<AppPasswordInput>,
                           onSubmit: @escaping () -> Void = {}) -> some View {
        safeAreaInset(edge: .bottom, spacing: 0) {
            if let field = input.wrappedValue.active {
                AppPasswordKeypad(input: input, field: field, onSubmit: onSubmit)
            }
        }
        .onDisappear { input.wrappedValue.clear() }
    }
}

private struct AppPasswordKeypad: View {
    @Binding var input: AppPasswordInput
    let field: AppPasswordInput.Field
    let onSubmit: () -> Void
    @Environment(\.verticalSizeClass) private var verticalSize
    @Environment(\.colorScheme) private var scheme
    private var compact: Bool { verticalSize == .compact }

    var body: some View {
        VStack(spacing: compact ? 4 : 6) {
            Button { input.close() } label: {
                Image(systemName: "keyboard.chevron.compact.down")
                    .font(.body)
                    .frame(width: 44, height: compact ? 32 : 40)
                    .contentShape(Rectangle())
            }
            .accessibilityLabel(appText("キーパッドを閉じる", "Hide keypad"))
            .frame(maxWidth: .infinity, alignment: .trailing)
            .padding(.trailing, 4)
            ForEach(0..<4, id: \.self) { row in
                HStack(spacing: 6) {
                    if row < 3 {
                        ForEach(0..<3, id: \.self) { column in
                            number(at: row * 3 + column)
                        }
                    } else {
                        Button { input.backspace() } label: {
                            Image(systemName: "delete.backward")
                                .font(.system(size: 21))
                                .keyFrame(compact: compact)
                        }
                        .accessibilityLabel(appText("1桁削除", "Delete last digit"))
                        .disabled(input[field].isEmpty)
                        number(at: 9)
                        Button {
                            if input.confirm() { onSubmit() }
                        } label: {
                            Text(appText("決定", "Done"))
                                .font(.system(size: 17, weight: .semibold))
                                .foregroundStyle(.white)
                                .keyFrame(compact: compact)
                                .background(Color.blue, in: .rect(cornerRadius: 10))
                        }
                        .disabled(!input.canConfirm)
                        .opacity(input.canConfirm ? 1 : 0.45)
                    }
                }
            }
        }
        .buttonStyle(.plain)
        .padding(.horizontal, 5)
        .padding(.bottom, compact ? 4 : 34)
        .frame(maxWidth: compact ? 640 : 500)
        .frame(maxWidth: .infinity)
        .background {
            UnevenRoundedRectangle(topLeadingRadius: 26, topTrailingRadius: 26)
                .fill(scheme == .dark ? Color(white: 0.13) : Color(uiColor: .systemGray5))
                .ignoresSafeArea(edges: .bottom)
        }
    }

    private func number(at index: Int) -> some View {
        let digit = input.digits[index]
        return Button { input.append(digit) } label: {
            Text(verbatim: String(digit))
                .font(.system(size: 22))
                .monospacedDigit()
                .keyFrame(compact: compact)
                .background(scheme == .dark ? Color(white: 0.27) : .white,
                            in: .rect(cornerRadius: 10))
        }
        .accessibilityLabel(Text(verbatim: String(digit)))
    }
}

private extension View {
    func keyFrame(compact: Bool) -> some View {
        frame(maxWidth: .infinity, minHeight: compact ? 44 : 48)
            .contentShape(Rectangle())
    }
}
