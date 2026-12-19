import SwiftUI

// Keep quantities attached to their output. A transaction can contain change,
// other participants' funds and multiple assets with the same display name.
struct UTxOFlowView: View {
    let signing: CardanoSigningRequest
    @Environment(\.timeZone) private var timeZone

    private var review: CardanoTransactionReview { signing.review }

    var body: some View {
        Section {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Label(signing.network, systemImage: "globe")
                    Spacer()
                    Label(signing.mode.title, systemImage: signing.mode == .safe ? "shield.checkered" : "signature")
                }
                .font(.subheadline.weight(.medium))
                .foregroundStyle(.secondary)
                if signing.isPartial {
                    partialNotice
                }
                amounts
                if let slot = signing.validUntil {
                    Divider()
                    expiry(slot)
                }
                let kinds = signing.details.map(\.kind)
                if kinds.contains(.rewardScript) || signing.hasUnknownSpend || kinds.contains(.scriptOutput) {
                    caution(appText("交換時の受取トークンと最低受取数量は検証できません。", "The swap token and minimum amount you will receive cannot be verified."))
                }
                if kinds.contains(.loss) {
                    caution(appText("失敗時は担保を失うおそれがあります。実額と返却先の所有者は未確認です。",
                                    "Execution failure may cost you collateral. Its value and return address ownership are unverified."))
                }
                if kinds.contains(.mint) || kinds.contains(.burn) {
                    caution(appText("トークンの発行・焼却があります。対象と数量を確認してください。",
                                    "This transaction mints or burns tokens. Check the assets and quantities."))
                }
            }
            .padding(.vertical, 6)
            .fixedSize(horizontal: false, vertical: true)
        }

        if review.outputs.contains(where: { !$0.assets.isEmpty }) {
            Section {
                ForEach(review.outputs) { output in
                    if !output.assets.isEmpty {
                        VStack(alignment: .leading, spacing: 6) {
                            Text(signing.outputTitle(output.index))
                                .font(.caption.weight(.medium))
                                .foregroundStyle(.secondary)
                            ForEach(Array(output.assets.enumerated()), id: \.offset) { _, asset in
                                ReviewPair(label: asset.displayName, value: asset.quantity.formatted())
                                    .font(.subheadline)
                            }
                        }
                        .padding(.vertical, 2)
                    }
                }
            } header: {
                Text(appText("出力別のトークン（最小単位）", "Tokens by output (base units)"))
            } footer: {
                Text(appText("自分以外への出力を含む場合があります。名前だけで判断せず、出力一覧でポリシーIDを照合してください。",
                             "Outputs may belong to others. Check each token’s policy ID in Outputs. Names can be reused."))
            }
        }
    }

    private func caution(_ message: String) -> some View {
        Label(message, systemImage: "exclamationmark.triangle.fill")
            .labelStyle(.titleAndIcon)
            .font(.footnote.weight(.medium))
            .foregroundStyle(.primary, .orange)
            .fixedSize(horizontal: false, vertical: true)
    }

    private var partialNotice: some View {
        VStack(alignment: .leading, spacing: 5) {
            Label(appText("部分署名・支出総額は不明", "Partial signature · Total spending unknown"),
                  systemImage: "exclamationmark.triangle.fill")
                .font(.subheadline.bold()).foregroundStyle(.red)
            let total = signing.inputCount + signing.missingInputCount
            Text(appText("入力\(total)件のうち\(signing.missingInputCount)件は明細がありません。取引全体に署名するため、同じ鍵の別の資産も失うおそれがあります。",
                         "\(signing.missingInputCount) of \(total) inputs lack details. Signing covers the entire transaction and could spend other assets controlled by the same key."))
            if signing.hasUnknownSpend {
                Text(appText("明細のない入力で実行されるスクリプトは未確認です。",
                             "The script for the unreported input cannot be verified."))
                    .fontWeight(.medium)
            }
        }
        .font(.footnote)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(.red.opacity(0.09), in: RoundedRectangle(cornerRadius: 12))
    }

    private var amounts: some View {
        VStack(alignment: .leading, spacing: 9) {
            ReviewPair(label: appText("全出力合計（\(review.outputs.count)件）", "All outputs (\(review.outputs.count))"),
                       value: amount(review.totalOutputLovelace))
                .font(.headline)
            Text(appText("お釣りや他の参加者への出力も合計に含めます。", "Includes any change and outputs to other participants."))
                .font(.caption).foregroundStyle(.secondary)
            Divider()
            ReviewPair(label: appText("ネットワーク手数料", "Network fee"), value: amount(review.feeLovelace))
            ReviewPair(label: signing.isPartial
                       ? appText("申告入力小計（\(signing.inputCount)件）", "Reported subtotal (\(signing.inputCount) inputs)")
                       : appText("申告入力合計（\(signing.inputCount)件）", "Reported total (\(signing.inputCount) inputs)"),
                       value: amount(signing.reportedInput))
            if let change = signing.delegation {
                if change.withdrawal > 0 {
                    ReviewPair(label: appText("報酬引き出し", "Reward withdrawal"), value: amount(change.withdrawal))
                }
                if change.refund > 0 {
                    ReviewPair(label: appText("ステーク預託金返金", "Stake deposit refund"), value: amount(change.refund))
                }
                if change.deposit > 0 {
                    ReviewPair(label: appText("ステーク登録預託金", "Stake deposit"), value: amount(change.deposit))
                }
                if change.legacyDeposit {
                    Text(appText("旧形式の預託金は2 ADAと仮定しています。", "Legacy deposits are assumed to be 2 ADA."))
                        .font(.footnote).foregroundStyle(.orange)
                }
            }
            if let rep = signing.representative, rep.amount > 0 {
                ReviewPair(label: rep.kind == 16 ? appText("DRep登録預託金", "DRep deposit") : appText("DRep預託金返金", "DRep refund"),
                           value: amount(rep.amount))
            }
            ForEach(Array(signing.details.enumerated()), id: \.offset) { _, row in
                switch row.kind {
                case .donation:
                    ReviewPair(label: appText("国庫への寄付", "Treasury donation"), value: row.value)
                case .proposalDeposit:
                    ReviewPair(label: appText("議案の預託金", "Proposal deposit"), value: row.value)
                case .loss:
                    ReviewPair(label: appText("失敗時の担保額（申告）", "Collateral at risk (declared)"), value: row.value)
                        .foregroundStyle(.orange)
                case .returnAmount:
                    ReviewPair(label: appText("担保返却額", "Collateral return"), value: row.value)
                default:
                    EmptyView()
                }
            }
        }
        .font(.subheadline)
    }

    @ViewBuilder private func expiry(_ slot: UInt64) -> some View {
        if let date = signing.expiresAt {
            let text = expiryText(date)
            TimelineView(.periodic(from: .now, by: 1)) { context in
                if signing.isExpired(at: context.date) {
                    Label(CardanoSigningRequest.Failure.expired.message, systemImage: "clock.badge.exclamationmark")
                        .font(.subheadline.bold()).foregroundStyle(.red)
                }
                ReviewPair(label: appText("有効期限", "Expires"), value: text)
                    .font(.footnote)
            }
        } else {
            ReviewPair(label: appText("期限スロット", "Expiry slot"), value: String(slot))
            Text(appText("日時を特定できないため、スロット番号で期限を確認してください。",
                         "The expiry date is unavailable. Check the expiry slot."))
                .font(.footnote).foregroundStyle(.secondary)
        }
    }

    private func expiryText(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.calendar = Calendar(identifier: .gregorian)
        formatter.timeZone = timeZone
        formatter.dateFormat = "yyyy-MM-dd HH:mm:ss (ZZZZ)"
        return formatter.string(from: date)
    }

    private func amount(_ lovelace: UInt64) -> String {
        "\(CardanoTransactionReview.formatADA(lovelace)) ADA"
    }
}

// Avoid ellipses on amounts, including when Dynamic Type is enabled.
struct ReviewPair: View {
    let label: String
    let value: String

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 8) {
                Text(verbatim: label).fixedSize(horizontal: true, vertical: false)
                Spacer(minLength: 0)
                Text(verbatim: value).fontWeight(.semibold).monospacedDigit()
                    .fixedSize(horizontal: true, vertical: false)
            }
            VStack(alignment: .leading, spacing: 3) {
                Text(verbatim: label)
                Text(verbatim: value).fontWeight(.semibold).monospacedDigit()
            }
        }
        .fixedSize(horizontal: false, vertical: true)
        .accessibilityElement(children: .combine)
    }
}

extension CardanoSigningRequest {
    func outputTitle(_ index: UInt32) -> String {
        let isScript = details.contains {
            $0.kind == .scriptOutput && $0.value.split(separator: " ", maxSplits: 1).first == "#\(index)"
        }
        return isScript
            ? appText("出力 \(index) · スクリプト宛", "Output \(index) · Script")
            : appText("出力 \(index)", "Output \(index)")
    }
}
