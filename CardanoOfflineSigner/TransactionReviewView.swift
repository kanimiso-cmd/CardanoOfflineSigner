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

    var body: some View {
        NavigationStack {
            List {
                if let signing {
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
                footer()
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
