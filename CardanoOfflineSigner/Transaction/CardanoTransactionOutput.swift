//
//  CardanoTransactionOutput.swift
//  CardanoOfflineSigner
//
//

import Foundation
import CardanoRustBridge

enum CardanoTransactionOutput {

    struct Info {
        let index: UInt32
        let lovelace: UInt64
        let address: Data
        let flags: UInt32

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

    static func parse(
        _ transaction: Data,
        index: UInt32
    ) -> Info? {

        guard !transaction.isEmpty,
              transaction.count <= 65_536 else {
            return nil
        }

        var output = [UInt8](repeating: 0, count: 256)

        let status: Int32 = transaction.withUnsafeBytes { input in
            output.withUnsafeMutableBufferPointer { result in
                cardano_ffi_transaction_output(
                    input.bindMemory(to: UInt8.self).baseAddress,
                    transaction.count,
                    index,
                    result.baseAddress,
                    result.count
                )
            }
        }

        guard status == 1 else {
            print("STEP 15-D Output FFI failed: \(status)")
            return nil
        }

        func readUInt32(_ start: Int) -> UInt32 {
            (0..<4).reduce(UInt32(0)) { value, i in
                value | (UInt32(output[start + i]) << (i * 8))
            }
        }

        let lovelace = (0..<8).reduce(UInt64(0)) { value, i in
            value | (UInt64(output[i]) << (i * 8))
        }

        let addressLength = Int(readUInt32(8))
        let flags = readUInt32(12)

        guard addressLength > 0,
              addressLength <= 240,
              flags & ~UInt32(7) == 0,
              output[(16 + addressLength)..<256]
                .allSatisfy({ $0 == 0 }) else {
            return nil
        }

        let address = Data(
            output[16..<(16 + addressLength)]
        )

        return Info(
            index: index,
            lovelace: lovelace,
            address: address,
            flags: flags
        )
    }
}
