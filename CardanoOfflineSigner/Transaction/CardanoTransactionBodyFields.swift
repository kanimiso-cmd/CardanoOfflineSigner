//
//  CardanoTransactionBodyFields.swift
//  CardanoOfflineSigner
//
//
import Foundation
import CardanoRustBridge

// STEP 15-F-1-8
// Rust FFIからTransaction BodyのCBORキーを取得する。
// この段階では署名可否を判定しない。

enum CardanoTransactionBodyFields {

    static func parse(_ transaction: Data) -> [UInt64]? {

        guard !transaction.isEmpty,
              transaction.count <= 65_536 else {
            return nil
        }

        var output = [UInt8](repeating: 0, count: 520)

        let status: Int32 = transaction.withUnsafeBytes { input in
            output.withUnsafeMutableBufferPointer { result in
                cardano_ffi_transaction_body_fields(
                    input.bindMemory(to: UInt8.self).baseAddress,
                    transaction.count,
                    result.baseAddress,
                    result.count
                )
            }
        }

        guard status == 1 else {
            print("STEP 15-F Body Fields FFI: FAIL (\(status))")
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

        let count = Int(readUInt32(0))

        guard count > 0, count <= 64 else {
            return nil
        }

        // 予約領域を確認
        guard output[4..<8].allSatisfy({ $0 == 0 }) else {
            return nil
        }

        var keys: [UInt64] = []

        for index in 0..<count {
            let start = 8 + index * 8
            keys.append(readUInt64(start))
        }

        // 未使用領域はゼロであること
        let used = 8 + count * 8

        guard output[used..<520].allSatisfy({ $0 == 0 }) else {
            return nil
        }

        // キーが昇順かつ重複なしであること
        guard zip(keys, keys.dropFirst())
            .allSatisfy({ $0 < $1 }) else {
            return nil
        }

        return keys
    }
}
