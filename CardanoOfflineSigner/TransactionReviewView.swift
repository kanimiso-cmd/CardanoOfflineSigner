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

    @ViewBuilder private var signingAction: some View {
        if let signing, !signing.modeIsCurrent {
            Text(CardanoSigningRequest.Failure.modeChanged.message).foregroundStyle(.red)
        } else {
            footer().disabled(signing?.advanced == true && acknowledged != signing?.reviewID)
        }
    }

    var body: some View {
        NavigationStack {
            List {
                if let signing {
                    UTxOFlowView(signing: signing)
                    ReviewNotices(request: signing)
                    if let delegation = signing.delegation {
                        DelegationReviewSection(change: delegation)
                    }
                    if signing.advanced {
                        AdvancedReview(request: signing)
                    }
                    if let metadata = signing.metadata {
                        MetadataReviewSection(metadata: metadata)
                    }
                } else {
                    Section(appText("トランザクション", "Transaction")) {
                        ReviewPair(label: appText("全出力合計", "Total output"), value: "\(review.totalOutputADA) ADA")
                        ReviewPair(label: appText("手数料", "Fee"), value: "\(review.feeADA) ADA")
                        ReviewPair(label: appText("出力件数", "Output count"), value: String(review.outputs.count))
                    }
                }
                outputs
                TechnicalReview(review: review, signing: signing)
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

    private var outputs: some View {
        Section(appText("出力一覧", "Outputs")) {
            if memoLoadFailed {
                Text(appText("送金先メモを読み込めませんでした。", "Could not load address memos."))
                    .font(.caption).foregroundStyle(.secondary)
            }
            ForEach(review.outputs) { output in
                VStack(alignment: .leading, spacing: 8) {
                    ReviewPair(label: signing?.outputTitle(output.index) ?? appText("出力 \(output.index)", "Output \(output.index)"),
                               value: "\(output.amountADA) ADA")
                        .font(.headline)
                    Text(output.ownershipDescription)
                        .font(.caption).foregroundStyle(.secondary)
                    let address = signing?.outputAddresses[Int(output.index)]
                    if let address, let name = memos[address] {
                        Label(name, systemImage: "bookmark")
                            .font(.subheadline.bold())
                    }
                    Text(verbatim: address ?? output.addressHex)
                        .fixedSize(horizontal: false, vertical: true)
                        .font(.footnote.monospaced())
                        .textSelection(.enabled)
                    if let address {
                        Button(memos[address] == nil ? appText("送金先メモを付ける", "Add address memo") : appText("送金先メモを編集", "Edit address memo")) {
                            memoDestination = MemoDestination(address: address)
                        }
                        .buttonStyle(.borderless)
                        .font(.subheadline)
                    }
                    if !output.assets.isEmpty {
                        Text(appText("トークン（最小単位）", "Tokens (base units)")).font(.caption).foregroundStyle(.secondary)
                        ForEach(Array(output.assets.enumerated()), id: \.offset) { _, asset in
                            TokenReview(asset: asset)
                        }
                    }
                    if output.hasDatum {
                        Label(appText("Datumあり", "Includes a datum"), systemImage: "info.circle").font(.caption)
                    }
                    if output.hasScriptRef {
                        Label(appText("参照スクリプトあり", "Includes a script reference"), systemImage: "info.circle").font(.caption)
                    }
                }
                .padding(.vertical, 4)
            }
        }
    }
}

private struct TokenReview: View {
    let asset: CardanoTransactionAssets.Asset

    var body: some View {
        DisclosureGroup {
            ReviewValue(title: appText("ポリシーID", "Policy ID"), value: asset.policyIDHex)
            ReviewValue(title: appText("アセット名（16進数）", "Asset name (hex)"),
                        value: asset.assetNameHex.isEmpty ? appText("（空）", "(Empty)") : asset.assetNameHex)
        } label: {
            VStack(alignment: .leading, spacing: 4) {
                ReviewPair(label: asset.displayName, value: asset.quantity.formatted())
                    .font(.subheadline)
                Text(appText("ポリシーID", "Policy ID") + "  \(asset.policyIDHex.prefix(8))…\(asset.policyIDHex.suffix(8))")
                    .font(.caption.monospaced()).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(10)
        .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 10))
    }
}

private struct DelegationReviewSection: View {
    let change: CardanoSigningRequest.Delegation

    var body: some View {
        Section(appText("ステーキングと報酬", "Staking and rewards")) {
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

struct PartialApprovalButton: View {
    let request: CardanoSigningRequest
    let proceed: () -> Void
    @State private var confirming = false

    var body: some View {
        Button(appText("部分署名に進む", "Review partial signature")) { confirming = true }
            .alert(appText("支出総額が不明な取引です", "Total spending is unknown"), isPresented: $confirming) {
                Button(appText("キャンセル", "Cancel"), role: .cancel) {}
                Button(appText("リスクを了承して鍵を選ぶ", "Accept risk and select key"), role: .destructive, action: proceed)
            } message: {
                Text(request.partialWarning)
            }
    }
}

private extension CardanoSigningRequest.Detail {
    enum Group {
        case amount, operation, signatures, execution, references
    }

    // Exhaustive so new bridge fields cannot silently disappear from review.
    var group: Group {
        switch kind {
        case .loss, .returnAmount: .amount
        case .drepVoter, .otherVoter, .voteYes, .voteNo, .voteAbstain, .governanceAnchor,
             .proposal, .proposalDeposit, .proposalReturn, .treasury, .donation, .mint, .burn,
             .policyKey, .collateralKey, .collateralSum, .returnAddress, .returnToken: .operation
        case .required, .existingKey, .nativeKey: .signatures
        case .unknownInput, .collateralOnly, .collateral, .reference: .references
        case .scriptReference, .scriptOutput, .scriptInput, .datumHash, .inlineDatum, .native,
             .plutus, .datum, .spend, .unknownSpend, .policy, .rewardScript, .integrity: .execution
        }
    }

    var title: String {
        switch kind {
        case .drepVoter: appText("議案に投票するDRep ID（署名鍵 3/0）", "Voting DRep ID (signing key 3/0)")
        case .otherVoter: appText("その他の投票者（CBOR・別途署名が必要）", "Other voter (CBOR, separate authorization required)")
        case .voteYes: appText("賛成する議案ID", "Vote YES on action")
        case .voteNo: appText("反対する議案ID", "Vote NO on action")
        case .voteAbstain: appText("棄権する議案ID", "Abstain on action")
        case .governanceAnchor: appText("公開情報URLとハッシュ（未取得）", "Anchor URL and hash (not fetched)")
        case .proposal: appText("議案の提出（種類とCBOR）", "Submit proposal (type and CBOR)")
        case .proposalDeposit: appText("議案の預託金", "Proposal deposit")
        case .proposalReturn: appText("議案の預託金返却先", "Proposal refund address")
        case .treasury: appText("国庫の残高（申告）", "Declared treasury balance")
        case .donation: appText("国庫への寄付額", "Treasury donation")
        case .mint: appText("CNT発行数とポリシーID.資産名（16進）", "CNT mint quantity and policy ID.asset name (hex)")
        case .burn: appText("CNT焼却数とポリシーID.資産名（16進）", "CNT burn quantity and policy ID.asset name (hex)")
        case .scriptReference: appText("出力に添付する参照スクリプトの種類とハッシュ", "Output reference script type and hash")
        case .scriptOutput: appText("スクリプト出力とハッシュ", "Script output and hash")
        case .scriptInput: appText("スクリプト入力と申告ハッシュ", "Script input and reported hash")
        case .datumHash: appText("出力とDatumハッシュ", "Output and datum hash")
        case .inlineDatum: appText("出力とインラインDatum（CBOR）", "Output and inline datum (CBOR)")
        case .existingKey: appText("既存署名の鍵ハッシュ", "Existing signer key hash")
        case .required: appText("必要な署名者の鍵ハッシュ", "Required signer hash")
        case .native: appText("発行ポリシーIDとスクリプト（CBOR）", "Policy ID and native script (CBOR)")
        case .nativeKey: appText("発行条件の鍵ハッシュ", "Policy signer hash")
        case .policyKey: appText("署名に使う発行鍵とハッシュ", "Policy signing path and hash")
        case .plutus: appText("Plutusバージョンとハッシュ", "Plutus version and hash")
        case .datum: "Datum (CBOR)"
        case .unknownSpend: appText("明細のない入力の実行データ（スクリプト未確認）", "Spend redeemer for unreported input (script unverified)")
        case .spend: appText("入力の実行データ（Redeemer）", "Spend redeemer")
        case .rewardScript: appText("報酬欄のスクリプト（0 ADA）と実行データ", "Withdrawal script (0 ADA) and redeemer")
        case .policy: appText("発行・焼却の実行データ（Redeemer）", "Mint or burn redeemer")
        case .integrity: appText("本体のスクリプトデータハッシュ", "Script data hash in body")
        case .loss: appText("実行失敗時の担保額（本体記載）", "Collateral at risk (declared)")
        case .unknownInput: appText("明細のない入力（取引IDと出力番号）", "Unknown input (transaction ID and output index)")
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

private struct ReviewNotices: View {
    let request: CardanoSigningRequest

    var body: some View {
        Section {
            VStack(alignment: .leading, spacing: 9) {
                if request.advanced {
                    Label(appText("意図した操作と一致する場合のみ署名してください。", "Sign only if you intended these operations."),
                          systemImage: "exclamationmark.triangle.fill")
                        .font(.subheadline.bold()).foregroundStyle(.orange)
                }
                let kinds = request.details.map(\.kind)
                if kinds.contains(.integrity) || kinds.contains(.reference) || kinds.contains(.required) || kinds.contains(.native) {
                    Text(appText("スクリプト実行結果・実行データのハッシュとの整合性・参照先・必要な署名が揃うかは未確認です。",
                                 "Script execution, the script data hash against execution data, reference contents and signature completeness are unverified."))
                }
                Text(appText("入力額・入力資産・UTxOの実在性はオフラインで照合できません。お釣りを含む全出力のアドレスと金額を確認してください。",
                             "Input amounts, assets and UTxO existence cannot be verified offline. Check every output address and amount, including change."))
                if kinds.contains(.rewardScript) {
                    Text(appText("報酬欄の0 ADAはスクリプト実行用で、この項目の報酬受取はありません。",
                                 "The 0 ADA withdrawal triggers a script and pays no rewards."))
                }
                let existing = kinds.filter { $0 == .existingKey }.count
                if existing > 0 {
                    Text(appText("既存署名\(existing)件を検証済みです。署名者の身元や取引の安全性は確認できません。QRには新しい署名だけを含めます。",
                                 "\(existing) existing signatures verified. Signer identities and transaction safety are unknown. The QR returns only new signatures."))
                }
            }
            .font(.footnote)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.vertical, 3)
        }
    }
}

private struct AdvancedReview: View {
    let request: CardanoSigningRequest

    var body: some View {
        let operations = request.details.filter { $0.group == .operation }
        if request.representative != nil || !operations.isEmpty {
            Section(appText("取引の操作と返却先", "Actions and returns")) {
                if let rep = request.representative {
                    Text(rep.kind == 16 ? appText("自分のDRepを登録", "Register your DRep") :
                            rep.kind == 17 ? appText("自分のDRepを退任", "Retire your DRep") :
                            appText("自分のDRep情報を更新", "Update your DRep"))
                        .font(.headline)
                    ReviewValue(title: "DRep ID", value: rep.id)
                    if rep.amount > 0 {
                        LabeledContent(rep.kind == 16 ? appText("預託金", "Deposit") : appText("預託金返金", "Refund"),
                                       value: "\(CardanoTransactionReview.formatADA(rep.amount)) ADA")
                    }
                    if let url = rep.anchorURL {
                        ReviewValue(title: appText("公開情報URL（未取得）", "Public URL (not fetched)"), value: url)
                    } else if rep.kind != 17 {
                        Text(appText("公開情報の指定なし", "No anchor specified"))
                    }
                }
                ForEach(Array(operations.enumerated()), id: \.offset) { _, row in
                    operation(row)
                }
            }
        }
    }

    @ViewBuilder private func operation(_ row: CardanoSigningRequest.Detail) -> some View {
        let parts = row.value.split(separator: "\n", maxSplits: 1, omittingEmptySubsequences: false)
        switch row.kind {
        case .mint, .burn, .returnToken:
            let action = row.kind == .mint ? appText("発行", "Mint") :
                row.kind == .burn ? appText("焼却", "Burn") : appText("担保返却トークン", "Collateral return token")
            DisclosureGroup {
                ReviewValue(title: row.title, value: row.value)
            } label: {
                VStack(alignment: .leading, spacing: 5) {
                    ReviewPair(label: action, value: String(parts[0]))
                    if parts.count == 2 {
                        Text(verbatim: String(parts[1])).font(.caption.monospaced()).lineLimit(1).truncationMode(.middle)
                    }
                }
            }
        case .proposal, .governanceAnchor, .policyKey:
            let name = row.kind == .proposal ? appText("議案の提出", "Submit proposal") :
                row.kind == .policyKey ? appText("発行鍵で署名", "Sign with policy key") : appText("公開情報URL（未取得）", "Anchor URL (not fetched)")
            DisclosureGroup {
                ReviewValue(title: row.title, value: row.value)
            } label: {
                ReviewValue(title: name, value: String(parts[0]))
            }
        case .otherVoter:
            DisclosureGroup(appText("その他の投票者（別途署名が必要）", "Other voter (separate signature required)")) {
                ReviewValue(title: row.title, value: row.value)
            }
        default:
            ReviewValue(title: row.title, value: row.value)
            if row.kind == .returnAddress {
                Text(appText("担保の返却先が自分のアドレスか確認してください。", "Check that the collateral return address is yours."))
                    .font(.footnote).foregroundStyle(.secondary)
            }
        }
    }
}

private struct TechnicalReview: View {
    let review: CardanoTransactionReview
    let signing: CardanoSigningRequest?

    var body: some View {
        Section(appText("技術情報", "Technical details")) {
            DisclosureGroup(appText("取引ハッシュと本体情報", "Transaction hash and body")) {
                ReviewValue(title: appText("取引ハッシュ", "Transaction hash"), value: review.transactionHashHex)
                ReviewValue(title: appText("取引本体のフィールド", "Body fields"),
                            value: review.bodyFieldKeys.map(String.init).joined(separator: ", "))
                if let slot = signing?.validFrom {
                    ReviewValue(title: appText("開始スロット", "First valid slot"), value: String(slot))
                }
                if let slot = signing?.validUntil {
                    ReviewValue(title: appText("期限スロット", "Expiry slot"), value: String(slot))
                }
                if let metadata = signing?.metadata {
                    ReviewValue(title: appText("補助データハッシュ", "Auxiliary data hash"), value: metadata.hash)
                }
            }
            if let signing {
                DisclosureGroup(appText("入力明細・担保・参照UTxO", "Inputs, collateral and references")) {
                    ForEach(signing.inputs) { input in
                        ReviewValue(title: appText("申告入力", "Reported input") + " · \(CardanoTransactionReview.formatADA(input.lovelace)) ADA",
                                    value: input.id)
                    }
                    rows(signing, group: .references)
                }
                if signing.details.contains(where: { $0.group == .signatures }) || signing.delegation != nil || signing.representative != nil {
                    DisclosureGroup(appText("署名鍵・導出パス", "Signing keys and paths")) {
                        if let change = signing.delegation {
                            ReviewValue(title: appText("ステーク鍵", "Stake key"), value: "m/1852'/1815'/\(change.account)'/2/0")
                        }
                        if let rep = signing.representative {
                            ReviewValue(title: appText("DRep鍵", "DRep key"), value: "m/1852'/1815'/\(rep.credential.account)'/3/0")
                            if let hash = rep.anchorHash {
                                ReviewValue(title: appText("公開情報ハッシュ", "Anchor hash"), value: hash)
                            }
                        }
                        rows(signing, group: .signatures)
                    }
                }
                if signing.details.contains(where: { $0.group == .execution }) {
                    DisclosureGroup(appText("スクリプト・実行データ・CBOR", "Scripts, redeemers and CBOR")) {
                        rows(signing, group: .execution)
                    }
                }
            }
        }
    }

    private func rows(_ request: CardanoSigningRequest, group: CardanoSigningRequest.Detail.Group) -> some View {
        ForEach(Array(request.details.filter { $0.group == group }.enumerated()), id: \.offset) { _, row in
            ReviewValue(title: row.title, value: row.value)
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
