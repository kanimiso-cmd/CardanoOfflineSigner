//
//  CardanoTransactionSummary.swift
//  CardanoOfflineSigner
//
//
import Foundation
import CardanoRustBridge

enum CardanoTransactionSummary {

    struct Result {
        let feeLovelace: UInt64
        let outputCount: UInt32
    }

    static func parse(_ transaction: Data) -> Result? {
        guard !transaction.isEmpty,
              transaction.count <= 65_536 else {
            return nil
        }

        var output = [UInt8](repeating: 0, count: 16)

        let status: Int32 = transaction.withUnsafeBytes { input in
            output.withUnsafeMutableBufferPointer { result in
                cardano_ffi_transaction_summary(
                    input.bindMemory(to: UInt8.self).baseAddress,
                    transaction.count,
                    result.baseAddress,
                    result.count
                )
            }
        }

        guard status == 1 else {
            print("STEP 15-C Summary FFI failed: \(status)")
            return nil
        }

        // u64 little-endian
        let fee = (0..<8).reduce(UInt64(0)) {
            $0 | (UInt64(output[$1]) << ($1 * 8))
        }

        // u32 little-endian
        let count = (0..<4).reduce(UInt32(0)) {
            $0 | (UInt32(output[$1 + 8]) << ($1 * 8))
        }

        guard output[12..<16].allSatisfy({ $0 == 0 }) else {
            print("STEP 15-C Reserved bytes are not zero")
            return nil
        }

        return Result(
            feeLovelace: fee,
            outputCount: count
        )
    }
}
