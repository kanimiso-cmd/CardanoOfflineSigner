//
//  TransactionReviewView.swift
//  CardanoOfflineSigner
//
//

import SwiftUI

struct TransactionReviewView<Footer: View>: View {
    private struct MemoDestination: Identifiable {
        let address: String
        var id: String { address }
    }

    @State private var acknowledged: UUID?
    @Environment(\.timeZone) private var timeZone
    @State private var confirmingCancel = false
    @State private var memos: [String: String] = [:]
    @State private var memoDestination: MemoDestination?
    @State private var memoLoadFailed = false
    let review: CardanoTransactionReview
    let signing: CardanoSigningRequest?
    let onCancel: (() -> Void)?
    @ViewBuilder let footer: () -> Footer

    init(
        review: CardanoTransactionReview, signing: CardanoSigningRequest,
        onCancel: @escaping () -> Void, @ViewBuilder footer: @escaping () -> Footer
    ) {
        self.review = review
        self.signing = signing
        self.onCancel = onCancel
        self.footer = footer
    }

    #if DEBUG
    init(review: CardanoTransactionReview) where Footer == EmptyView {
        self.review = review
        self.signing = nil
        self.onCancel = nil
        self.footer = { EmptyView() }
    }
    #endif

    private var signingAction: some View {
        footer().disabled(signing?.advanced == true && acknowledged != signing?.reviewID)
    }

    private func expiryText(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.calendar = Calendar(identifier: .gregorian)
        formatter.timeZone = timeZone
        formatter.dateFormat = "yyyy-MM-dd HH:mm:ss (ZZZZ)"
        return formatter.string(from: date)
    }

    var body: some View {
        NavigationStack {
            List {
                if let signing {
                    if signing.advanced {
                        AdvancedReview(request: signing)
                    }
                    if let delegation = signing.delegation {
                        DelegationReviewSection(change: delegation)
                    }
                    if let metadata = signing.metadata {
                        MetadataReviewSection(metadata: metadata)
                    }
                    Section(appText("UTxOの流れ", "UTxO flow")) {
                        UTxOFlowView(signing: signing)
                    }
                }

                Section(appText("トランザクション", "Transaction")) {
                    if signing == nil {
                        LabeledContent(appText("手数料", "Fee"), value: "\(review.feeADA) ADA")
                        LabeledContent(appText("全出力合計", "Total output"), value: "\(review.totalOutputADA) ADA")
                        LabeledContent(appText("出力件数", "Output count"), value: "\(review.outputs.count)")
                    }

                    VStack(alignment: .leading, spacing: 6) {
                        Text(appText("トランザクションハッシュ", "Transaction Hash"))
                            .font(.caption)
                            .foregroundStyle(.secondary)

                        Text(review.transactionHashHex)
                            .font(.system(
                                .caption,
                                design: .monospaced
                            ))
                            .textSelection(.enabled)
                    }
                    VStack(alignment: .leading, spacing: 6) {
                        Text(appText("取引本体のフィールド", "Transaction Body Fields"))
                            .font(.caption)
                            .foregroundStyle(.secondary)

                        Text(
                            review.bodyFieldKeys
                                .map(String.init)
                                .joined(separator: ", ")
                        )
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                    }
                }

                if let signing {
                    Section(appText("ネットワークと有効期間", "Network and validity")) {
                        LabeledContent(appText("ネットワーク", "Network"), value: signing.network)
                        if let validFrom = signing.validFrom {
                            LabeledContent(appText("開始スロット", "First valid slot"), value: String(validFrom))
                        }
                        if let validUntil = signing.validUntil {
                            if let expiry = signing.expiresAt {
                                ReviewValue(title: appText("有効期限", "Expires at"), value: expiryText(expiry))
                            } else {
                                Text(signing.network == "Testnet"
                                     ? appText("テストネットの種類を特定できないため、期限はスロット番号で表示します。", "The specific test network is unknown. Check the expiry slot.")
                                     : appText("有効期限が日時の表示範囲を超えています。", "The expiry is outside the displayable date range."))
                                    .font(.footnote).foregroundStyle(.secondary)
                            }
                            LabeledContent(appText("期限スロット", "Expiry slot"), value: String(validUntil))
                        }
                    }
                }

                Section(appText("出力一覧", "Outputs")) {
                    if memoLoadFailed {
                        Text(appText("送金先メモを読み込めませんでした。", "Could not load address memos."))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    ForEach(review.outputs) { output in
                        VStack(
                            alignment: .leading,
                            spacing: 8
                        ) {
                            HStack {
                                Text(appText("出力 \(output.index)", "Output \(output.index)"))
                                    .font(.headline)

                                Spacer()

                                Text("\(output.amountADA) ADA")
                                    .font(.subheadline.bold())
                            }

                            Text(output.ownershipDescription)
                                .font(.caption)
                                .foregroundStyle(.secondary)

                            let address = signing?.outputAddresses[Int(output.index)]
                            if let address, let name = memos[address] {
                                Label(name, systemImage: "bookmark")
                                    .font(.subheadline.bold())
                            }
                            Text(address ?? output.addressHex)
                                .fixedSize(horizontal: false, vertical: true)
                                .font(.system(
                                    .caption,
                                    design: .monospaced
                                ))
                                .textSelection(.enabled)

                            if let address {
                                Button(memos[address] == nil ? appText("送金先メモを付ける", "Add address memo") : appText("送金先メモを編集", "Edit address memo")) {
                                    memoDestination = MemoDestination(address: address)
                                }
                                .buttonStyle(.borderless)
                                .font(.subheadline)
                            }

                            // STEP 15-F-2-11
                            // Outputに含まれるネイティブトークン一覧

                           if !output.assets.isEmpty {

                               VStack(alignment: .leading, spacing: 10) {

                                   Text(appText("ネイティブトークン", "Native tokens"))
                                       .font(.subheadline.bold())

                                   ForEach(
                                       Array(output.assets.enumerated()),
                                       id: \.offset
                                   ) { _, asset in

                                       VStack(alignment: .leading, spacing: 5) {

                                           HStack {
                                               Text(asset.displayName)
                                                   .font(.subheadline.bold())

                                               Spacer()

                                               Text(asset.quantity.formatted())
                                                   .font(.subheadline.monospacedDigit())
                                           }

                                           Text(appText("ポリシーID", "Policy ID"))
                                               .font(.caption2)
                                               .foregroundStyle(.secondary)

                                           Text(asset.policyIDHex)
                                               .font(.system(
                                                   .caption2,
                                                   design: .monospaced
                                               ))
                                               .textSelection(.enabled)

                                           Text(appText("アセット名（16進数）", "Asset Name (Hex)"))
                                               .font(.caption2)
                                               .foregroundStyle(.secondary)

                                           Text(
                                               asset.assetNameHex.isEmpty
                                                   ? appText("(空)", "(Empty)")
                                                   : asset.assetNameHex
                                           )
                                           .font(.system(
                                               .caption2,
                                               design: .monospaced
                                           ))
                                           .textSelection(.enabled)
                                       }
                                       .padding(10)
                                       .background(
                                           Color.gray.opacity(0.08),
                                           in: RoundedRectangle(cornerRadius: 8)
                                       )
                                   }
                               }
                               .padding(.top, 8)
                           }
                            if output.hasMultiAsset {
                                Label(
                                    appText("ネイティブトークンあり", "Includes native tokens"),
                                    systemImage: "info.circle"
                                )
                                .font(.caption)
                            }

                            if output.hasDatum {
                                Label(
                                    appText("Datumあり", "Includes a datum"),
                                    systemImage: "info.circle"
                                )
                                .font(.caption)
                            }

                            if output.hasScriptRef {
                                Label(
                                    appText("Script Referenceあり", "Includes a script reference"),
                                    systemImage: "info.circle"
                                )
                                .font(.caption)
                            }
                        }
                        .padding(.vertical, 4)
                    }
                }

                #if DEBUG
                if signing == nil {
                    Section {
                        Label(appText("署名機能は無効です", "Signing disabled"), systemImage: "lock.shield")
                        Text(appText("この画面では取引内容の解析結果を表示します。", "This screen shows the parsed transaction."))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                #endif
                if let signing, signing.advanced {
                    Section {
                        Toggle(appText("上級取引の内容とリスクを確認しました", "I reviewed the advanced operations and risks"),
                               isOn: Binding(get: { acknowledged == signing.reviewID },
                                             set: { acknowledged = $0 ? signing.reviewID : nil }))
                    }
                }
                if let signing, signing.expiresAt != nil {
                    TimelineView(.periodic(from: .now, by: 1)) { _ in
                        if signing.isExpired() {
                            Text(CardanoSigningRequest.Failure.expired.message)
                                .foregroundStyle(.red)
                                .fontWeight(.semibold)
                        } else {
                            signingAction
                        }
                    }
                } else {
                    signingAction
                }
            }
            .navigationTitle(appText("取引確認", "Review transaction"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                if onCancel != nil {
                    ToolbarItem(placement: .cancellationAction) {
                        Button(appText("キャンセル", "Cancel")) { confirmingCancel = true }
                    }
                }
            }
        }
        .alert(appText("署名を中止しますか？", "Cancel signing?"), isPresented: $confirmingCancel) {
            Button(appText("署名を中止する", "Cancel signing"), role: .destructive) { onCancel?() }
            Button(appText("取引確認に戻る", "Return to review"), role: .cancel) {}
        }
        .task {
            guard signing != nil else { return }
            do {
                memos = try AddressMemoStore.live().load()
            } catch {
                memoLoadFailed = true
            }
        }
        .sheet(item: $memoDestination) { destination in
            AddressMemoEditor(address: destination.address, name: memos[destination.address] ?? "") {
                memos = $0
                memoLoadFailed = false
            }
        }
    }
}

private struct DelegationReviewSection: View {
    let change: CardanoSigningRequest.Delegation

    var body: some View {
        Section(appText("ステーキングと報酬", "Staking and rewards")) {
            LabeledContent(appText("ステーク鍵", "Stake key"), value: "m/1852'/1815'/\(change.account)'/2/0")
            ReviewValue(title: appText("ステークアドレス", "Stake address"), value: change.rewardAddress)
            if change.withdrawal > 0 {
                LabeledContent(appText("報酬引き出し", "Reward withdrawal"),
                               value: "\(CardanoTransactionReview.formatADA(change.withdrawal)) ADA")
            }
            if change.refund > 0 {
                Label(appText("ステーク鍵の登録を解除します", "Deregister stake key"), systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.orange)
                LabeledContent(appText("戻る預託金", "Deposit refund"),
                               value: "\(CardanoTransactionReview.formatADA(change.refund)) ADA")
                if change.legacyDeposit {
                    Text(appText("旧形式のため返金額を2 ADAと仮定しています。", "This legacy certificate assumes a 2 ADA refund."))
                        .font(.footnote)
                }
            }
            if let pool = change.poolID {
                ReviewValue(title: appText("ステーキング委任先（プールID）", "Stake pool ID"), value: pool)
            }
            if let vote = change.vote {
                switch vote {
                case .representative(let id):
                    ReviewValue(title: appText("投票権の委任先（DRep ID）", "Voting power delegation (DRep ID)"), value: id)
                case .abstain:
                    Label(appText("投票権の委任先：常に棄権", "Voting power delegation – Always abstain"), systemImage: "minus.circle")
                case .noConfidence:
                    Label(appText("投票権の委任先：常に不信任", "Voting power delegation – Always no confidence"), systemImage: "exclamationmark.circle")
                }
            }
            if change.deposit > 0 {
                LabeledContent(appText("ステーク鍵の登録預託金", "Stake key registration deposit"),
                               value: "\(CardanoTransactionReview.formatADA(change.deposit)) ADA")
                if change.legacyDeposit {
                    Text(appText("旧形式の登録証明書に金額はなく、預託金を2 ADAと仮定して照合しています。", "This legacy registration does not specify the deposit. The balance check assumes 2 ADA."))
                        .font(.footnote)
                }
            }
            Text(appText("下の出力一覧で送金先と金額も確認してください。", "Check all output addresses and amounts below."))
                .font(.footnote).foregroundStyle(.secondary)
        }
    }
}

private struct AdvancedReview: View {
    let request: CardanoSigningRequest

    var body: some View {
        Section(appText("上級取引", "Advanced transaction")) {
            Label(appText("意図した操作と一致する場合のみ署名してください。", "Sign only if you intended these operations."),
                  systemImage: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange)
            if let rep = request.representative {
                Text(rep.kind == 16 ? appText("自分のDRepを登録", "Register your DRep") :
                        rep.kind == 17 ? appText("自分のDRepを退任", "Retire your DRep") :
                        appText("自分のDRep情報を更新", "Update your DRep"))
                    .font(.headline)
                ReviewValue(title: "DRep ID", value: rep.id)
                ReviewValue(title: appText("DRep鍵", "DRep key"), value: "m/1852'/1815'/\(rep.credential.account)'/3/0")
                if rep.amount > 0 {
                    LabeledContent(rep.kind == 16 ? appText("預託金", "Deposit") : appText("預託金返金", "Refund"),
                                   value: "\(CardanoTransactionReview.formatADA(rep.amount)) ADA")
                }
                if let url = rep.anchorURL, let hash = rep.anchorHash {
                    ReviewValue(title: appText("公開情報URL（未取得）", "Public URL (not fetched)"), value: url)
                    ReviewValue(title: appText("公開情報ハッシュ", "Anchor hash"), value: hash)
                } else if rep.kind != 17 {
                    Text(appText("公開情報の指定なし", "No anchor specified"))
                }
            }
            if !request.details.isEmpty {
                Text(appText("スクリプトの実行結果、入力資産、参照先、必要な署名がすべて揃うかは確認できません。", "Execution, input assets, reference contents and completeness of signatures cannot be verified offline."))
                    .font(.footnote)
                if request.details.contains(where: { $0.kind == .loss }) {
                    Text(appText("実行失敗時に担保を失う可能性があります。返却先が自分のアドレスか確認してください。担保の実額、返却先の所有者、実行データと本体のハッシュの一致は未検証です。", "Execution failure may consume collateral. Verify that the return address is yours. Actual collateral, return ownership and the script data hash against execution data are unverified."))
                        .foregroundStyle(.orange)
                }
                ForEach(Array(request.details.enumerated()), id: \.offset) { _, row in
                    ReviewValue(title: title(row.kind), value: row.value)
                }
            }
        }
    }

    private func title(_ kind: CardanoSigningRequest.Detail.Kind) -> String {
        switch kind {
        case .mint: appText("CNT発行数とポリシーID.資産名（16進）", "CNT mint quantity and policy ID.asset name (hex)")
        case .burn: appText("CNT焼却数とポリシーID.資産名（16進）", "CNT burn quantity and policy ID.asset name (hex)")
        case .scriptOutput: appText("スクリプト出力とハッシュ", "Script output and hash")
        case .scriptInput: appText("スクリプト入力と申告ハッシュ", "Script input and reported hash")
        case .datumHash: appText("出力とDatumハッシュ", "Output and datum hash")
        case .inlineDatum: appText("出力とインラインDatum（CBOR）", "Output and inline datum (CBOR)")
        case .required: appText("必要な署名者の鍵ハッシュ", "Required signer hash")
        case .native: appText("発行ポリシーIDとスクリプト（CBOR）", "Policy ID and native script (CBOR)")
        case .nativeKey: appText("発行条件の鍵ハッシュ", "Policy signer hash")
        case .policyKey: appText("署名に使う発行鍵とハッシュ", "Policy signing path and hash")
        case .plutus: appText("Plutusバージョンとハッシュ", "Plutus version and hash")
        case .datum: "Datum (CBOR)"
        case .spend: appText("入力の実行データ（Redeemer）", "Spend redeemer")
        case .policy: appText("発行・焼却の実行データ（Redeemer）", "Mint or burn redeemer")
        case .integrity: appText("本体のスクリプトデータハッシュ", "Script data hash in body")
        case .loss: appText("実行失敗時の担保額（本体記載）", "Collateral at risk (declared)")
        case .collateralOnly: appText("担保専用の署名対象", "Additional collateral input")
        case .collateralKey: appText("担保の支払い鍵とアドレス", "Collateral signing path and address")
        case .collateralSum: appText("担保入力合計（申告）", "Total reported collateral inputs")
        case .collateral: appText("担保UTxO", "Collateral UTxO")
        case .reference: appText("参照UTxO", "Reference UTxO")
        case .returnAddress: appText("担保返却先", "Collateral return address")
        case .returnAmount: appText("担保返却額", "Collateral return amount")
        case .returnToken: appText("返却トークン数とポリシーID.資産名（16進）", "Return quantity and policy ID.asset name (hex)")
        }
    }
}

private struct MetadataReviewSection: View {
    let metadata: CardanoSigningRequest.Metadata

    var body: some View {
        Section(appText("取引メタデータ", "Transaction metadata")) {
            Label(appText("送信すると内容が公開されます。以下はウォレットが指定したデータです。", "This wallet-supplied data will be public on chain."), systemImage: "eye")
                .font(.footnote)
            ForEach(metadata.entries) { entry in
                ReviewValue(title: appText("ラベル \(entry.id)", "Label \(entry.id)"), value: entry.value)
            }
            ReviewValue(title: appText("補助データハッシュ", "Auxiliary data hash"), value: metadata.hash)
        }
    }
}

private struct ReviewValue: View {
    let title: String
    let value: String

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.subheadline.bold())
            Text(verbatim: value)
                .font(.system(.footnote, design: .monospaced))
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)
        }
        .padding(.vertical, 4)
    }
}
