//
//  RealMultiAccountsURFactory.swift
//  CardanoOfflineSigner
//
//

import Foundation
import URKit

enum RealMultiAccountsURFactory {

    static func makeUR(cborData: Data) throws -> UR {
        // CBORを復元してURオブジェクトへ変換
        let decodedCBOR = try CBOR(cborData)

        let ur = try UR(
            type: "crypto-multi-accounts",
            cbor: decodedCBOR
        )

        // 既存のValidatorで構造を確認
        guard MultiAccountsValidator.isValid(ur) else {
            throw URFactoryError.validationFailed
        }

        return ur
    }

    enum URFactoryError: Error {
        case validationFailed
    }
}
