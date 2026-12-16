#if DEBUG
//
//  CardanoWarningCode.swift
//  CardanoOfflineSigner
//
//
import Foundation

enum CardanoWarningCode: UInt32 {
    case inputAmountUnverified = 1001
    case reportedBalanceMismatch = 1002
    case inputCredentialNotMatched = 1003
    case outputOwnershipUnverified = 1004
    case signingNotEvaluated = 1005
}

enum CardanoWarningDecoder {
    static func decode(_ rawCode: UInt32) -> CardanoWarningCode? {
        CardanoWarningCode(rawValue: rawCode)
    }
}

import CardanoRustBridge

enum CardanoWarningValidationError: Error {
    case unknownCode
    case invalidSeverity
    case severityMismatch
    case invalidCount
}

enum CardanoWarningValidator {

    static func validate(
        _ data: CardanoWarningFfiData
    ) throws -> CardanoWarningCode {

        guard let code = CardanoWarningDecoder.decode(data.code) else {
            throw CardanoWarningValidationError.unknownCode
        }

        let expectedSeverity: UInt32
        let requiresCount: Bool

        switch code {
        case .inputAmountUnverified:
            expectedSeverity = 2
            requiresCount = false

        case .reportedBalanceMismatch:
            expectedSeverity = 1
            requiresCount = false

        case .inputCredentialNotMatched:
            expectedSeverity = 1
            requiresCount = true

        case .outputOwnershipUnverified:
            expectedSeverity = 2
            requiresCount = true

        case .signingNotEvaluated:
            expectedSeverity = 3
            requiresCount = false
        }

        guard (1...3).contains(data.severity) else {
            throw CardanoWarningValidationError.invalidSeverity
        }

        guard data.severity == expectedSeverity else {
            throw CardanoWarningValidationError.severityMismatch
        }

        guard data.has_count <= 1 else {
            throw CardanoWarningValidationError.invalidCount
        }

        if requiresCount {
            guard data.has_count == 1 && data.count > 0 else {
                throw CardanoWarningValidationError.invalidCount
            }
        } else {
            guard data.has_count == 0 && data.count == 0 else {
                throw CardanoWarningValidationError.invalidCount
            }
        }

        return code
    }
}
#endif
