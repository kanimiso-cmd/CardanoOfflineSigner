//
//  CardanoTransactionReview.swift
//  CardanoOfflineSigner
//
//
import Foundation

// STEP 15-E-4
// 取引内容の表示用データモデル。
// この段階では署名・承認機能を持たない。

struct CardanoTransactionReview {

    struct Output: Identifiable {
        let index: UInt32
        let lovelace: UInt64
        let address: Data
        let flags: UInt32
        let assets: [CardanoTransactionAssets.Asset]

        var id: UInt32 { index }

        // アドレスの所有者はまだ確認できない。
        var ownershipDescription: String {
            appText("所有者未確認", "Owner unverified")
        }

        var addressHex: String {
            address.map {
                String(format: "%02x", $0)
            }.joined()
        }

        var amountADA: String {
            CardanoTransactionReview.formatADA(lovelace)
        }

        var hasMultiAsset: Bool {
            flags & 1 != 0
        }

        var hasDatum: Bool {
            flags & 2 != 0
        }

        var hasScriptRef: Bool {
            flags & 4 != 0
        }
    }

    let transactionHash: Data
    let feeLovelace: UInt64
    let outputs: [Output]
    let totalOutputLovelace: UInt64
    let bodyFieldKeys: [UInt64]

    var transactionHashHex: String {
        transactionHash.map {
            String(format: "%02x", $0)
        }.joined()
    }

    var feeADA: String {
        Self.formatADA(feeLovelace)
    }

    var totalOutputADA: String {
        Self.formatADA(totalOutputLovelace)
    }

    var hasSpecialOutputs: Bool {
        outputs.contains { $0.flags != 0 }
    }

    // STEP 15時点では絶対に署名を許可しない。
    // 取引全体の検証機能が完成するまで固定。
    var canSign: Bool {
        false
    }

    // 浮動小数点を使わずにADA金額を表示
    static func formatADA(_ lovelace: UInt64) -> String {
        let ada = lovelace / 1_000_000
        let remainder = lovelace % 1_000_000

        return "\(ada)." +
            String(format: "%06llu", remainder)
    }

    // 既存のRust FFI経由で取引情報を取得
    static func parse(_ transaction: Data) -> Self? {

        guard let hash =
                CardanoTransactionHasher.hash(transaction),
              hash.count == 32,
              let summary =
                CardanoTransactionSummary.parse(transaction)
        else {
            return nil
        }
        guard let bodyFields =
            CardanoTransactionBodyFields.parse(transaction) else {
            return nil
        }

        // 試作段階の処理件数上限
        guard summary.outputCount > 0,
              summary.outputCount <= 100 else {
            return nil
        }

        var parsedOutputs: [Output] = []
        var total: UInt64 = 0

        for index in 0..<summary.outputCount {

            guard let info =
                    CardanoTransactionOutput.parse(
                        transaction,
                        index: index
                    )
            else {
                return nil
            }
            guard let assets = CardanoTransactionAssets.parse(
                transaction: transaction,
                outputIndex: index
            ) else {
                print("STEP 15-F-2 Asset parsing failed: Output \(index)")
                return nil
            }

            // Rustが返したMultiAssetフラグとの整合性を確認
            guard info.hasMultiAsset == !assets.isEmpty else {
                print("STEP 15-F-2 Asset flag mismatch: Output \(index)")
                return nil
            }

            // 未定義フラグは拒否
            guard info.flags & ~UInt32(7) == 0 else {
                return nil
            }

            // 金額の整数オーバーフローを防止
            let (nextTotal, overflow) =
                total.addingReportingOverflow(info.lovelace)

            guard !overflow else {
                return nil
            }

            total = nextTotal

            parsedOutputs.append(
                Output(
                    index: index,
                    lovelace: info.lovelace,
                    address: info.address,
                    flags: info.flags,
                    assets: assets
                )
            )
        }

        guard parsedOutputs.count ==
                Int(summary.outputCount) else {
            return nil
        }

        return Self(
            transactionHash: hash,
            feeLovelace: summary.feeLovelace,
            outputs: parsedOutputs,
            totalOutputLovelace: total,
            bodyFieldKeys: bodyFields
        )
    }
}
