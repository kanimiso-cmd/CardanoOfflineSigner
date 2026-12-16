//
//  CardanoTransactionAssets.swift
//  CardanoOfflineSigner
//
//

import Foundation
import CardanoRustBridge

// STEP 15-F-2-9
// Transaction Output内のネイティブトークンを取得する。
// 署名可否の判定は行わない。

enum CardanoTransactionAssets {

    struct Asset {
        let policyID: Data
        let assetName: Data
        let quantity: UInt64

        var policyIDHex: String {
            policyID.map {
                String(format: "%02x", $0)
            }.joined()
        }

        var assetNameHex: String {
            assetName.map {
                String(format: "%02x", $0)
            }.joined()
        }

        // 表示可能なUTF-8の場合だけ参考名を表示
        var displayName: String {
            guard !assetName.isEmpty,
                  let name = String(
                    data: assetName,
                    encoding: .utf8
                  ),
                  !name.unicodeScalars.contains(where: {
                    CharacterSet.controlCharacters.contains($0)
                  })
            else {
                return appText("(名前なし・または非テキスト)", "(No name or non-text name)")
            }

            return name
        }
    }

    private enum ReadResult {
        case asset(Asset)
        case end
        case failure
    }

    private static func readOne(
        transaction: Data,
        outputIndex: UInt32,
        assetIndex: UInt32
    ) -> ReadResult {

        var buffer = [UInt8](repeating: 0, count: 80)

        let status: Int32 = transaction.withUnsafeBytes { input in
            buffer.withUnsafeMutableBufferPointer { result in
                cardano_ffi_transaction_asset(
                    input.bindMemory(to: UInt8.self).baseAddress,
                    transaction.count,
                    outputIndex,
                    assetIndex,
                    result.baseAddress,
                    result.count
                )
            }
        }

        if status == 2 {
            return .end
        }

        guard status == 1 else {
            print("STEP 15-F Asset FFI failed: \(status)")
            return .failure
        }

        let quantity = (0..<8).reduce(UInt64(0)) { value, i in
            value | (UInt64(buffer[i]) << (i * 8))
        }

        let nameLength = (0..<4).reduce(UInt32(0)) { value, i in
            value | (UInt32(buffer[8 + i]) << (i * 8))
        }

        guard nameLength <= 32 else {
            return .failure
        }

        let length = Int(nameLength)

        // 未使用領域がゼロであることを確認
        guard buffer[(40 + length)..<80]
            .allSatisfy({ $0 == 0 }) else {
            return .failure
        }

        let policyID = Data(buffer[12..<40])
        let assetName = Data(buffer[40..<(40 + length)])

        return .asset(
            Asset(
                policyID: policyID,
                assetName: assetName,
                quantity: quantity
            )
        )
    }

    // 指定Outputに含まれる全資産を取得する
    // nil: 解析失敗
    // []:  ネイティブトークンなし
    static func parse(
        transaction: Data,
        outputIndex: UInt32
    ) -> [Asset]? {

        guard !transaction.isEmpty,
              transaction.count <= 65_536 else {
            return nil
        }

        var assets: [Asset] = []

        // Rust側の上限は256資産
        // 最後のindex 256で終端も確認する
        for index in 0...256 {

            let result = readOne(
                transaction: transaction,
                outputIndex: outputIndex,
                assetIndex: UInt32(index)
            )

            switch result {

            case .asset(let asset):
                // 257件目が返ってきたら受け付けない
                guard index < 256 else {
                    return nil
                }

                assets.append(asset)

            case .end:
                return assets

            case .failure:
                return nil
            }
        }

        return nil
    }
}
