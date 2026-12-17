import SwiftUI

struct UTxOFlowView: View {
    let signing: CardanoSigningRequest

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            stage(appText("入力UTxO（申告）", "Reported input UTxOs"), icon: "tray.and.arrow.down", tint: .blue) {
                LabeledContent(appText("\(signing.inputCount.formatted())件の合計", "Total for \(signing.inputCount.formatted()) inputs"), value: amount(signing.reportedInput))
                if let change = signing.delegation {
                    if change.withdrawal > 0 {
                        LabeledContent(appText("報酬引き出し", "Reward withdrawal"), value: amount(change.withdrawal))
                    }
                    if change.refund > 0 {
                        LabeledContent(appText("ステーク預託金返金", "Stake deposit refund"), value: amount(change.refund))
                    }
                }
                if let rep = signing.representative, rep.kind == 17 {
                    LabeledContent(appText("DRep預託金返金", "DRep deposit refund"), value: amount(rep.amount))
                }
                DisclosureGroup(appText("入力ごとの金額と参照", "Input amounts and references")) {
                    ForEach(signing.inputs) { input in
                        VStack(alignment: .leading, spacing: 4) {
                            LabeledContent("UTxO #\(input.outputIndex)", value: amount(input.lovelace))
                            Text(input.transactionIDHex)
                                .font(.system(.caption, design: .monospaced))
                                .textSelection(.enabled)
                                .accessibilityLabel(appText("入力元の取引ID \(input.transactionIDHex)", "Input transaction ID \(input.transactionIDHex)"))
                        }
                        .padding(.vertical, 4)
                    }
                }
            }

            Image(systemName: "arrow.down")
                .frame(maxWidth: .infinity)
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)

            stage(appText("取引での配分", "Transaction breakdown"), icon: "arrow.triangle.branch", tint: .teal) {
                LabeledContent(appText("出力 \(signing.review.outputs.count.formatted())件", "Outputs (\(signing.review.outputs.count.formatted()))"), value: amount(signing.review.totalOutputLovelace))
                LabeledContent(appText("ネットワーク手数料", "Network fee"), value: amount(signing.review.feeLovelace))
                if let registration = signing.delegation, registration.deposit > 0 {
                    LabeledContent(appText("ステーク鍵の登録預託金", "Stake key registration deposit"),
                                   value: amount(registration.deposit))
                }
                if let rep = signing.representative, rep.kind == 16 {
                    LabeledContent(appText("DRep登録預託金", "DRep registration deposit"), value: amount(rep.amount))
                }
                if signing.review.outputs.contains(where: { $0.hasMultiAsset }) {
                    Label(appText("ネイティブトークンは下の出力一覧で確認できます。", "Review native tokens in the output list below."), systemImage: "info.circle")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            Text(appText("入力額とUTxOの実在性はオフラインではチェーンと照合できません。出力一覧ですべてのアドレスと金額を確認してください。", "Input amounts and the existence of UTxOs cannot be checked against the blockchain offline. Check every output address and amount."))
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .padding(.vertical, 4)
    }

    private func stage<Content: View>(
        _ title: String, icon: String, tint: Color, @ViewBuilder content: () -> Content
    ) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Label(title, systemImage: icon)
                .font(.headline)
                .accessibilityAddTraits(.isHeader)
            content()
                .monospacedDigit()
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(tint.opacity(0.09), in: RoundedRectangle(cornerRadius: 12))
    }

    private func amount(_ lovelace: UInt64) -> String {
        "\(CardanoTransactionReview.formatADA(lovelace)) ADA"
    }
}
