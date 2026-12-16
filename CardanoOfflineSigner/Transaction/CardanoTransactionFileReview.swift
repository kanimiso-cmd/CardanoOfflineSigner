#if DEBUG
//
//  CardanoTransactionFileReview.swift
//  CardanoOfflineSigner
//
//

import Foundation
import CardanoRustBridge

// STEP 15-G-12-16
// Rust Transaction Review FFI (Version 1)
//
// 800バイトの取引構造レポートを取得する。
// 署名許可の判定には使用しない。

enum CardanoTransactionFieldReview {

    struct Field: Identifiable {
        let key: UInt64
        let classification: UInt32

        var id: UInt64 { key }

        var classificationDescription: String {
            switch classification {
            case 0:
                return "BasicField"
            case 1:
                return "RequiresValidation"
            case 2:
                return "Unsupported"
            default:
                return "Invalid"
            }
        }
    }

    struct Report {
        let ttl: UInt64?
        let structureStatus: UInt32
        let signingStatus: UInt32
        let fields: [Field]

        var hasUnsupportedFields: Bool {
            structureStatus == 2
        }

        // STEP 15では署名を絶対に許可しない
        var canSign: Bool {
            false
        }
    }

    static func parse(_ transaction: Data) -> Report? {

        guard !transaction.isEmpty,
              transaction.count <= 65_536 else {
            return nil
        }

        var output = [UInt8](repeating: 0, count: 800)

        let status: Int32 = transaction.withUnsafeBytes { input in
            output.withUnsafeMutableBufferPointer { result in
                cardano_ffi_transaction_review(
                    input.bindMemory(to: UInt8.self).baseAddress,
                    transaction.count,
                    result.baseAddress,
                    result.count
                )
            }
        }

        guard status == 1 else {
            print("STEP 15-G-12 Review FFI failed: \(status)")
            return nil
        }

        func readUInt32(_ start: Int) -> UInt32 {
            (0..<4).reduce(UInt32(0)) { value, i in
                value | (UInt32(output[start + i]) << (i * 8))
            }
        }

        func readUInt64(_ start: Int) -> UInt64 {
            (0..<8).reduce(UInt64(0)) { value, i in
                value | (UInt64(output[start + i]) << (i * 8))
            }
        }

        // Versionとバッファサイズ
        guard readUInt32(0) == 1,
              readUInt32(4) == 800 else {
            return nil
        }

        // TTL
        let rawTTL = readUInt64(8)
        let ttlPresent = readUInt32(16)

        guard ttlPresent <= 1 else {
            return nil
        }

        guard ttlPresent == 1 || rawTTL == 0 else {
            return nil
        }

        let ttl: UInt64? = ttlPresent == 1 ? rawTTL : nil

        // Structure / Signing
        let structureStatus = readUInt32(20)
        let signingStatus = readUInt32(24)

        guard structureStatus == 1 || structureStatus == 2 else {
            return nil
        }

        // NotEvaluated以外の署名審査状態を拒否
        guard signingStatus == 0 else {
            return nil
        }

        // Bodyフィールド
        let count = Int(readUInt32(28))

        guard count > 0, count <= 64 else {
            return nil
        }

        var fields: [Field] = []

        for index in 0..<count {
            let offset = 32 + index * 12

            let key = readUInt64(offset)
            let classification = readUInt32(offset + 8)

            guard classification <= 2 else {
                return nil
            }

            fields.append(
                Field(
                    key: key,
                    classification: classification
                )
            )
        }

        // 未使用領域のゼロ埋めを確認
        let used = 32 + count * 12

        guard output[used..<800].allSatisfy({ $0 == 0 }) else {
            return nil
        }

        // キーの昇順・重複なしを確認
        guard zip(fields, fields.dropFirst())
            .allSatisfy({ $0.key < $1.key }) else {
            return nil
        }

        // 必須キーと分類コードの整合性
        for key in [UInt64(0), 1, 2] {
            guard fields.contains(where: {
                $0.key == key && $0.classification == 0
            }) else {
                return nil
            }
        }

        if let ttlField = fields.first(where: { $0.key == 3 }) {
            guard ttlField.classification == 1,
                  ttlPresent == 1 else {
                return nil
            }
        } else {
            guard ttlPresent == 0 else {
                return nil
            }
        }

        // それ以外のキーは現段階では未対応
        guard fields.allSatisfy({
            switch $0.key {
            case 0, 1, 2:
                return $0.classification == 0
            case 3:
                return $0.classification == 1
            default:
                return $0.classification == 2
            }
        }) else {
            return nil
        }

        // フィールド分類と構造状態の整合性
        let hasUnsupported = fields.contains {
            $0.classification == 2
        }

        guard structureStatus == (hasUnsupported ? 2 : 1) else {
            return nil
        }

        return Report(
            ttl: ttl,
            structureStatus: structureStatus,
            signingStatus: signingStatus,
            fields: fields
        )
    }
}
#endif
