#if DEBUG
//
//  CardanoWarningTransfer.swift
//  CardanoOfflineSigner
//
//

import Foundation
import CardanoRustBridge

enum CardanoWarningTransferError: Error {
    case invalidXpubLength
    case ffiStatus(Int32)
    case invalidWarningCount
}

enum CardanoWarningTransfer {

    static func retrieve(
        transactionCBOR: Data,
        utxoCBOR: Data,
        accountXpub: Data,
        accountIndex: UInt32
    ) throws -> [CardanoWarningFfiData] {

        guard accountXpub.count == 64 else {
            throw CardanoWarningTransferError.invalidXpubLength
        }

        // 入力を全てのFFI呼び出しが終了するまで保持する。
        return try transactionCBOR.withUnsafeBytes { txBytes in
            try utxoCBOR.withUnsafeBytes { utxoBytes in
                try accountXpub.withUnsafeBytes { xpubBytes in

                    var required: UInt32 = 0

                    // 1回目：必要な警告件数を問い合わせる。
                    let queryStatus = withUnsafeMutablePointer(
                        to: &required
                    ) { countPtr in
                        cardano_ffi_transaction_warnings(
                            txBytes.bindMemory(to: UInt8.self).baseAddress,
                            txBytes.count,
                            utxoBytes.bindMemory(to: UInt8.self).baseAddress,
                            utxoBytes.count,
                            xpubBytes.bindMemory(to: UInt8.self).baseAddress,
                            xpubBytes.count,
                            accountIndex,
                            nil,
                            0,
                            countPtr
                        )
                    }

                    guard queryStatus == 0 else {
                        throw CardanoWarningTransferError.ffiStatus(queryStatus)
                    }

                    guard required <= 256 else {
                        throw CardanoWarningTransferError.invalidWarningCount
                    }

                    // 警告0件は正常終了として扱う。
                    if required == 0 {
                        return []
                    }

                    var warnings = [CardanoWarningFfiData](
                        repeating: CardanoWarningFfiData(
                            code: 0,
                            severity: 0,
                            count: 0,
                            has_count: 0
                        ),
                        count: Int(required)
                    )

                    let capacity = warnings.count
                    var written: UInt32 = 0

                    // 2回目：警告配列を取得する。
                    let copyStatus = warnings.withUnsafeMutableBufferPointer {
                        buffer in

                        withUnsafeMutablePointer(to: &written) {
                            countPtr in

                            cardano_ffi_transaction_warnings(
                                txBytes.bindMemory(to: UInt8.self).baseAddress,
                                txBytes.count,
                                utxoBytes.bindMemory(to: UInt8.self).baseAddress,
                                utxoBytes.count,
                                xpubBytes.bindMemory(to: UInt8.self).baseAddress,
                                xpubBytes.count,
                                accountIndex,
                                buffer.baseAddress,
                                capacity,
                                countPtr
                            )
                        }
                    }

                    guard copyStatus == 0 else {
                        throw CardanoWarningTransferError.ffiStatus(copyStatus)
                    }

                    guard written == required else {
                        throw CardanoWarningTransferError.invalidWarningCount
                    }

                    return warnings
                }
            }
        }
    }
}
#endif
