//
//  CardanoTransactionHasher.swift
//  CardanoOfflineSigner
//
//

import Foundation
import CardanoRustBridge

enum CardanoTransactionHasher {

    static func hash(_ transaction: Data) -> Data? {
        guard !transaction.isEmpty,
              transaction.count <= 65_536 else {
            return nil
        }

        var output = [UInt8](repeating: 0, count: 32)

        let result = transaction.withUnsafeBytes { inputBuffer in
            output.withUnsafeMutableBufferPointer { outputBuffer in
                cardano_ffi_transaction_hash(
                    inputBuffer.bindMemory(to: UInt8.self).baseAddress,
                    transaction.count,
                    outputBuffer.baseAddress,
                    outputBuffer.count
                )
            }
        }

        guard result == 1 else {
            print("Transaction hash FFI failed: \(result)")
            return nil
        }

        return Data(output)
    }
}
