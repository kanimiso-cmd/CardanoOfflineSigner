//
//  CardanoMigrationProtocol.swift
//  CardanoOfflineSigner
//
//

import Foundation
import CryptoKit

enum CardanoMigrationError: Error {
    case invalidSessionID
    case unsupportedVersion
    case unsupportedSuite
}

enum CardanoMigrationSuite: UInt16 {
    // X-Wing ML-KEM-768 + X25519
    // HKDF-SHA256 + AES-256-GCM
    case xwingHPKE = 0x0101
}

struct CardanoMigrationSession {

    static let supportedVersion: UInt16 = 1
    static let sessionIDSize = 32

    let version: UInt16
    let suite: CardanoMigrationSuite
    let sessionID: Data

    init(
        version: UInt16 = supportedVersion,
        suite: CardanoMigrationSuite = .xwingHPKE,
        sessionID: Data
    ) throws {
        guard version == Self.supportedVersion else {
            throw CardanoMigrationError.unsupportedVersion
        }

        guard sessionID.count == Self.sessionIDSize else {
            throw CardanoMigrationError.invalidSessionID
        }

        self.version = version
        self.suite = suite
        self.sessionID = sessionID
    }

    // 暗号学的乱数を使って新しいセッションを生成。
    static func generate() throws -> CardanoMigrationSession {
        let key = SymmetricKey(size: .bits256)

        let randomBytes = key.withUnsafeBytes {
            Data($0)
        }

        return try CardanoMigrationSession(
            sessionID: randomBytes
        )
    }

    // 認証対象データの基礎部分。
    // 固定順序・固定長・Big Endianでエンコード。
    func aadPrefix() -> Data {
        var result = Data(
            "CardanoOfflineSigner-Migration".utf8
        )

        appendUInt16(version, to: &result)
        appendUInt16(suite.rawValue, to: &result)
        result.append(sessionID)

        return result
    }

    private func appendUInt16(
        _ value: UInt16,
        to data: inout Data
    ) {
        data.append(UInt8((value >> 8) & 0xFF))
        data.append(UInt8(value & 0xFF))
    }
}
